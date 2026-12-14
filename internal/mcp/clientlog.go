package mcp

import (
	"context"
	"log/slog"
	"slices"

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
