package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type emptyIn struct{}
type emptyOut struct{}

// guardSession serves tools behind the middleware order of NewServer: "boom"
// panics, "slow" and "update_app" wait for the deadline and fail, "late"
// waits for the deadline and still succeeds, "fine" answers.
func guardSession(t *testing.T, log *slog.Logger) *sdk.ClientSession {
	t.Helper()
	s := sdk.NewServer(&sdk.Implementation{Name: "g", Version: "0"}, nil)
	s.AddReceivingMiddleware(toolTiming(log, time.Now), toolDeadline(), toolRecovery(log))
	sdk.AddTool(s, &sdk.Tool{Name: "boom"}, func(context.Context, *sdk.CallToolRequest, emptyIn) (*sdk.CallToolResult, emptyOut, error) {
		panic("kaput")
	})
	slow := func(ctx context.Context, _ *sdk.CallToolRequest, _ emptyIn) (*sdk.CallToolResult, emptyOut, error) {
		<-ctx.Done()
		return nil, emptyOut{}, &toolError{CodeNASError, "TrueNAS did not answer."}
	}
	sdk.AddTool(s, &sdk.Tool{Name: "slow"}, slow)
	sdk.AddTool(s, &sdk.Tool{Name: "update_app"}, slow)
	sdk.AddTool(s, &sdk.Tool{Name: "late"}, func(ctx context.Context, _ *sdk.CallToolRequest, _ emptyIn) (*sdk.CallToolResult, emptyOut, error) {
		<-ctx.Done()
		return nil, emptyOut{}, nil
	})
	sdk.AddTool(s, &sdk.Tool{Name: "fine"}, func(context.Context, *sdk.CallToolRequest, emptyIn) (*sdk.CallToolResult, emptyOut, error) {
		return nil, emptyOut{}, nil
	})
	ct, st := sdk.NewInMemoryTransports()
	ss, err := s.Connect(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "c", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func errCode(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if !res.IsError {
		t.Fatalf("not an error: %s", text(res))
	}
	var e struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal([]byte(text(res)), &e); err != nil {
		t.Fatalf("error text %q: %v", text(res), err)
	}
	return e.Error.Code
}

func TestPanicIsInternalAndServerKeepsServing(t *testing.T) {
	var buf syncBuf
	cs := guardSession(t, slog.New(slog.NewJSONHandler(&buf, nil)))
	res := call(t, cs, "boom", nil)
	if got := errCode(t, res); got != CodeInternal {
		t.Fatalf("code %q", got)
	}
	if strings.Contains(text(res), "kaput") {
		t.Fatalf("panic text leaked to the client: %s", text(res))
	}
	if r := call(t, cs, "fine", nil); r.IsError {
		t.Fatalf("server stopped serving: %s", text(r))
	}
	out := buf.String()
	if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, "kaput") || !strings.Contains(out, "goroutine") {
		t.Fatalf("panic not logged with its stack: %s", out)
	}
	if !strings.Contains(out, `"result":"internal"`) {
		t.Fatalf("tool call line: %s", out)
	}
}

func TestToolDeadline(t *testing.T) {
	old := ToolDeadline
	ToolDeadline = 80 * time.Millisecond
	t.Cleanup(func() { ToolDeadline = old })
	cs := guardSession(t, slog.New(slog.DiscardHandler))
	res := call(t, cs, "slow", nil)
	if got := errCode(t, res); got != CodeTimeout || strings.Contains(text(res), "list_apps") {
		t.Fatalf("read timeout: %s", text(res))
	}
	w := call(t, cs, "update_app", nil)
	if got := errCode(t, w); got != CodeTimeout || !strings.Contains(text(w), "may still be running") || !strings.Contains(text(w), "list_apps") {
		t.Fatalf("write timeout: %s", text(w))
	}
	if r := call(t, cs, "late", nil); r.IsError {
		t.Fatalf("late success turned into an error: %s", text(r))
	}
	if r := call(t, cs, "fine", nil); r.IsError {
		t.Fatalf("fine: %s", text(r))
	}
}

func TestToolCallLogHasBytes(t *testing.T) {
	var buf syncBuf
	cs := guardSession(t, slog.New(slog.NewJSONHandler(&buf, nil)))
	res := call(t, cs, "boom", nil)
	var line string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, `"msg":"tool call"`) {
			line = l
		}
	}
	if want := `"bytes":` + strconv.Itoa(len(text(res))); !strings.Contains(line, want) {
		t.Fatalf("want %s in %s", want, line)
	}
	if strings.Index(line, `"ms"`) > strings.Index(line, `"bytes"`) {
		t.Fatalf("bytes must follow ms: %s", line)
	}
	if n := resultBytes(&sdk.CallToolResult{Content: []sdk.Content{&sdk.ImageContent{}}}); n != 0 {
		t.Fatalf("no text, bytes %d", n)
	}
}
