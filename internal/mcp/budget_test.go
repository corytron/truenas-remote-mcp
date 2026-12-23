package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

// ToolListBudget is the trimmed size of descriptions plus input schemas with
// every feature on, plus 10% (design §5, D35). Raise it only on purpose.
const toolListBudget = 11490 // size 10,443 B (descriptions 6,478 + input schemas 3,965) + 10%; 8,209 B before list_vms, list_jobs, get_system_load and get_system_logs (D36)

func TestToolListBudget(t *testing.T) {
	r, _ := updateRig(t, func(o *Options) {
		o.Control, o.Logs, o.SystemLogs = o.Updater.(Controller), o.Updater.(LogReader), true
	})
	r.good = r.auth.tokenScope(t, "all", resource, 3600e9, controlScopes)
	cs := r.session(t)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	desc, schema := 0, 0
	for _, tl := range res.Tools {
		desc += len(tl.Description)
		b, _ := json.Marshal(tl.InputSchema)
		schema += len(b)
	}
	t.Logf("%d tools: descriptions %d B, input schemas %d B, total %d B", len(res.Tools), desc, schema, desc+schema)
	if toolListBudget > 0 && desc+schema > toolListBudget {
		t.Fatalf("tool list is %d B, budget %d B", desc+schema, toolListBudget)
	}
}
