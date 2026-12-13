package truenas

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// readMethods are the only non-write methods the client sends (design §4).
var readMethods = []string{"alert.list", "app.query", "app.upgrade_summary", "auth.login_ex", "core.get_jobs", "core.subscribe"}

// TestWriteAllowlist pins the write path (D27): writeMethods is exactly
// app.upgrade and app.pull_images, every method literal the package passes to
// call/callOn is a known read, and callWrite gets only allowlisted ones.
func TestWriteAllowlist(t *testing.T) {
	if got := slices.Sorted(maps.Keys(writeMethods)); !slices.Equal(got, []string{"app.pull_images", "app.upgrade"}) {
		t.Fatalf("writeMethods = %v", got)
	}
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			fn := sel.Sel.Name
			for _, a := range ce.Args {
				lit, ok := a.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				m, _ := strconv.Unquote(lit.Value)
				if !methodRE.MatchString(m) {
					continue
				}
				switch fn {
				case "call", "callOn":
					if !slices.Contains(readMethods, m) {
						t.Errorf("%s: %s(%q) is not a known read method", fset.Position(lit.Pos()), fn, m)
					}
				case "callWrite":
					if !writeMethods[m] {
						t.Errorf("%s: callWrite(%q) is not allowlisted", fset.Position(lit.Pos()), m)
					}
				}
				seen[fn+" "+m] = true
			}
			return true
		})
	}
	for _, w := range []string{"callWrite app.upgrade", "callWrite app.pull_images"} {
		if !seen[w] {
			t.Errorf("expected %s", w)
		}
	}
}

var methodRE = regexp.MustCompile(`^[a-z_]+\.[a-z_.]+$`)

// TestNoOtherAppWrites greps the whole module (outside tests and the
// contract tools) for app methods the server must never call.
func TestNoOtherAppWrites(t *testing.T) {
	banned := regexp.MustCompile(`"app\.(create|delete|update|stop|start|rollback|redeploy)"`)
	root := "../.."
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "test" || d.Name() == "tools" || d.Name() == "local" || strings.HasPrefix(d.Name(), ".")) && p != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if m := banned.Find(b); m != nil {
			t.Errorf("%s mentions %s", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCallWriteRefuses(t *testing.T) {
	c := &Client{pending: map[int64]chan frame{}}
	for _, m := range []string{"app.create", "app.delete", "app.update", "app.stop", "app.start", "app.rollback", "system.reboot", "app.query"} {
		if err := c.callWrite(context.Background(), m, nil, nil); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("callWrite(%q) = %v, want ErrWriteRefused", m, err)
		}
	}
	// An allowlisted method gets past the check (and fails only for want of a connection).
	if err := c.callWrite(context.Background(), "app.upgrade", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Errorf("callWrite(app.upgrade) = %v, want ErrNotConnected", err)
	}
}
