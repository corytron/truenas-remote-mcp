Fixture traces for the change tracker's pure step function.

Each testdata/traces/*.json is {"name": string, "steps": [{"input": Input, "entries": [Entry]}]}.
Start from the zero State. For each step, (state, entries') = Step(state, input);
entries' must equal "entries" exactly (field names as the Go json tags in step.go).
Seq of the first entry is 1 and rises by 1 per entry across the whole trace.
Entry has an optional "reason" (alert_cleared: resolved|dismissed). Input has "down" (read only when live is false): nas_unreachable is emitted only when live=false and down=true. First live step journals everything present (state starts empty).
Health facts (D31): Input has "fact_sources" (Fact types read this time) and "facts" [{type, subject, fact, value}]; health_changed entries carry "type", "subject", "fact", "value" (absent when the fact disappeared) and "prev_value" (absent when it appeared). Keys sort bytewise as type 0x1f subject 0x1f fact. traces/health.json covers appear, change, disappear, unnamed sources, not live.
