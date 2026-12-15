package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// clientLog logs one line per handshake (initialize, or server/discover in
// the newer protocol) and per tools/list (#80): which
// client asked, which scopes its grant carries and, for tools/list, how many
// tools it was sent. A client that later shows fewer tools than this was
// sent is reading its own cached copy. No tokens or addresses are logged;
// client strings are untrusted and sanitized.
func clientLog(log *slog.Logger) sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			res, err := next(ctx, method, req)
			switch method {
			case "initialize", "server/discover", "tools/list":
			default:
				return res, err
			}
			attrs := []any{"method", method}
			if ci := clientInfo(req); ci != nil {
				attrs = append(attrs, "client", short(ci.Name), "client_version", short(ci.Version))
			}
			if p, ok := req.GetParams().(*sdk.InitializeParams); ok && p != nil {
				attrs = append(attrs, "protocol", short(p.ProtocolVersion))
			}
			if ex := req.GetExtra(); ex != nil && ex.TokenInfo != nil {
				sc := slices.Clone(ex.TokenInfo.Scopes)
				slices.Sort(sc)
				attrs = append(attrs, "scopes", sc)
			}
			if r, ok := res.(*sdk.ListToolsResult); ok && r != nil {
				attrs = append(attrs, "tools", len(r.Tools))
			}
			if err != nil {
				attrs = append(attrs, "err", short(err.Error()))
			}
			log.Info("mcp client", attrs...)
			return res, err
		}
	}
}

func clientInfo(req sdk.Request) *sdk.Implementation {
	if r, ok := req.(interface{ ClientInfo() *sdk.Implementation }); ok {
		return r.ClientInfo()
	}
	return nil
}

// short sanitizes an untrusted string and caps it at 80 runes.
func short(s string) string {
	r := []rune(Sanitize(s))
	if len(r) > 80 {
		r = r[:80]
	}
	return string(r)
}

// toolTiming logs one INFO "tool call" line per tools/call (D34): the tool,
// how long the connector took in ms, the size of the answer in bytes (D35), the app count for tools that take
// names, the result (ok or the error code) and the OAuth client_id, so a
// slow answer can be split between the connector and the client.
func toolTiming(log *slog.Logger, now func() time.Time) sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			start := now()
			res, err := next(ctx, method, req)
			attrs := []any{"ms", now().Sub(start).Milliseconds(), "bytes", resultBytes(res)}
			if p, ok := req.GetParams().(*sdk.CallToolParamsRaw); ok && p != nil {
				attrs = append([]any{"tool", short(p.Name)}, attrs...)
				var a struct {
					Name  string   `json:"name"`
					Names []string `json:"names"`
				}
				if json.Unmarshal(p.Arguments, &a) == nil {
					if n := len(a.Names) + min(len(a.Name), 1); n > 0 {
						attrs = append(attrs, "apps", n)
					}
				}
			}
			attrs = append(attrs, "result", toolResult(res, err))
			if ex := req.GetExtra(); ex != nil && ex.TokenInfo != nil {
				if c, ok := ex.TokenInfo.Extra["client_id"].(string); ok {
					attrs = append(attrs, "client_id", short(c))
				}
			}
			log.Info("tool call", attrs...)
			return res, err
		}
	}
}

// resultBytes is the summed length of the text blocks of a tools/call result.
func resultBytes(res sdk.Result) int {
	r, ok := res.(*sdk.CallToolResult)
	if !ok || r == nil {
		return 0
	}
	n := 0
	for _, c := range r.Content {
		if t, ok := c.(*sdk.TextContent); ok {
			n += len(t.Text)
		}
	}
	return n
}

// toolResult is "ok" or the error code of a tools/call outcome.
func toolResult(res sdk.Result, err error) string {
	if err != nil {
		return "error"
	}
	r, ok := res.(*sdk.CallToolResult)
	if !ok || r == nil || !r.IsError {
		return "ok"
	}
	for _, c := range r.Content {
		if t, ok := c.(*sdk.TextContent); ok {
			var e struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal([]byte(t.Text), &e) == nil && e.Error.Code != "" {
				return short(e.Error.Code)
			}
		}
	}
	return "error"
}
