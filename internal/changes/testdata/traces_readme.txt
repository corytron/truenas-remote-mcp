Fixture traces for the change tracker's pure step function.

Each testdata/traces/*.json is {"name": string, "steps": [{"input": Input, "entries": [Entry]}]}.
Start from the zero State. For each step, (state, entries') = Step(state, input);
entries' must equal "entries" exactly (field names as the Go json tags in step.go).
Seq of the first entry is 1 and rises by 1 per entry across the whole trace.
Entry has an optional "reason" (alert_cleared: resolved|dismissed). Input has "down" (read only when live is false): nas_unreachable is emitted only when live=false and down=true. First live step journals everything present (state starts empty).
