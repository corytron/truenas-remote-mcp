package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolDeadline is the time every tools/call has in all (design §5, D35),
// under the 90 s write timeout. A variable so tests can shrink it.
var ToolDeadline = 85 * time.Second

// CodeTimeout is the tool error for a call that ran out of its deadline.
const CodeTimeout = "timeout"

const (
	timeoutReadMessage  = "The call took too long and was stopped. Try again."
	timeoutWriteMessage = "The call took too long and was stopped. The job may still be running on the NAS: check with list_apps before trying again."
)

// writeTools are the tools that change the NAS.
var writeTools = map[string]bool{"update_app": true, "control_app": true}

func toolErrorResult(e *toolError) *sdk.CallToolResult {
	var r sdk.CallToolResult
	r.SetError(e)
	return &r
}

func callToolName(req sdk.Request) string {
	if cp, ok := req.GetParams().(*sdk.CallToolParamsRaw); ok && cp != nil {
		return cp.Name
	}
	return ""
}

// toolRecovery catches a panic in a tool, logs it with its stack at ERROR and
// answers it as the tool error "internal" (design §5, D35).
func toolRecovery(log *slog.Logger) sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (res sdk.Result, err error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			defer func() {
				if p := recover(); p != nil {
					log.Error("tool panicked", "tool", short(callToolName(req)), "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
					res, err = toolErrorResult(&toolError{CodeInternal, "Internal error."}), nil
				}
			}()
			return next(ctx, method, req)
		}
	}
}

// toolDeadline gives every tools/call ToolDeadline. A call that fails after
// the deadline passed is answered as the tool error "timeout"; a success that
// arrives just past it is passed through (design §5, D35).
func toolDeadline() sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method != "tools/call" {
				return next(ctx, method, req)
			}
			dctx, cancel := context.WithTimeout(ctx, ToolDeadline)
			defer cancel()
			res, err := next(dctx, method, req)
			if !errors.Is(dctx.Err(), context.DeadlineExceeded) {
				return res, err
			}
			if r, ok := res.(*sdk.CallToolResult); err == nil && ok && r != nil && !r.IsError {
				return res, nil
			}
			msg := timeoutReadMessage
			if writeTools[callToolName(req)] {
				msg = timeoutWriteMessage
			}
			return toolErrorResult(&toolError{CodeTimeout, msg}), nil
		}
	}
}
