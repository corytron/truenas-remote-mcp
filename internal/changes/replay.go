package changes

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
)

// ReplayTrace is the trace fixture format (testdata/traces_readme.txt).
type ReplayTrace struct {
	Name  string `json:"name"`
	Steps []struct {
		Input   Input   `json:"input"`
		Entries []Entry `json:"entries"`
	} `json:"steps"`
}

// ReplayDir replays every *.json in dir through Step from the zero State and
// returns the number of traces replayed and one message per mismatching step.
func ReplayDir(dir string) (int, []string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return 0, nil, err
	}
	if len(files) == 0 {
		return 0, nil, fmt.Errorf("no *.json traces in %s", dir)
	}
	sort.Strings(files)
	var bad []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return 0, nil, err
		}
		var tr ReplayTrace
		if err := json.Unmarshal(b, &tr); err != nil {
			return 0, nil, fmt.Errorf("%s: %w", f, err)
		}
		var st State
		for i, step := range tr.Steps {
			var got []Entry
			st, got = Step(st, step.Input)
			if !reflect.DeepEqual(replayNorm(got), replayNorm(step.Entries)) {
				bad = append(bad, fmt.Sprintf("%s step %d:\n got  %+v\n want %+v", filepath.Base(f), i, got, step.Entries))
			}
		}
	}
	return len(files), bad, nil
}

func replayNorm(e []Entry) []Entry {
	if e == nil {
		return []Entry{}
	}
	return e
}
