// Command changes-replay replays directories of trace fixtures (the format in
// internal/changes/testdata/traces_readme.txt) through the Go Step and exits 1
// on any entry mismatch. Used with the GPU Monte Carlo's --emit-traces (design §8).
package main

import (
	"fmt"
	"os"

	"github.com/corytron/truenas-remote-mcp/internal/changes"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: changes-replay DIR...")
		os.Exit(2)
	}
	failed := false
	for _, dir := range os.Args[1:] {
		n, bad, err := changes.ReplayDir(dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "changes-replay:", err)
			os.Exit(2)
		}
		for _, m := range bad {
			fmt.Println("MISMATCH", m)
		}
		fmt.Printf("%s: %d traces, %d mismatching steps\n", dir, n, len(bad))
		failed = failed || len(bad) > 0
	}
	if failed {
		os.Exit(1)
	}
}
