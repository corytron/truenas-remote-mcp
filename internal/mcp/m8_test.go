package mcp

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// m8: a password of the wrong JSON type must not come back in the SDK's
// schema error.
func TestWrongTypePasswordNotEchoed(t *testing.T) {
	r, s, logs := vmRig(t, nil)
	cs := r.session(t)
	for _, pw := range []any{987654321, map[string]any{"k": "hunter-obj"}, []any{"hunter-list"}, true} {
		res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "edit_vm_device", Arguments: map[string]any{
			"vm": "beta", "action": "add", "type": "DISPLAY", "settings": map[string]any{"password": pw}, "confirm": true}})
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = text(res)
		}
		t.Logf("%v -> %s", pw, got)
		for _, bad := range []string{"987654321", "hunter-obj", "hunter-list"} {
			if strings.Contains(got, bad) || strings.Contains(logs.String(), bad) {
				t.Errorf("%q echoed: %s", bad, got)
			}
		}
	}
	noWrites(t, s)
}
