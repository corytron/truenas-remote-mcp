package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# Changelog

## Unreleased

### Added
- Next thing (#9).

## 1.0 beta 2 (2026-02-02)

### Fixed
- Beta two fix (#8).

## 1.0 beta 1 (2026-01-01)

### Added
- First thing (#1).
`

func fixture(t *testing.T, changelog string) notesArgs {
	t.Helper()
	d := t.TempDir()
	w := func(name, s string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return notesArgs{
		file:     w("CHANGELOG.md", changelog),
		names:    w("names.json", `{"1.0":"Alpha"}`),
		noteFile: w("notes.json", `{"Alpha":"Alpha means first."}`),
		release:  w("rel.md", "{codename_note}\n{version} {date} {tag} {repo}\n{changes}\n{image}@{digest}\n"),
		prerel:   w("pre.md", "PRE {version} {date}\n{changes}\n"),
		date:     "2026-03-03", image: "ghcr.io/o/r", digest: "sha256:abc", repo: "o/r",
	}
}

func TestTagTitle(t *testing.T) {
	for tag, want := range map[string]string{"v1.0": "1.0", "v1.0-beta.1": "1.0 beta 1", "v12.3-beta.10": "12.3 beta 10"} {
		got, _, _, err := tagTitle(tag)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", tag, got, err, want)
		}
	}
	for _, bad := range []string{"1.0", "v1", "v1.0-rc.1", "v1.0.1"} {
		if _, _, _, err := tagTitle(bad); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}

func TestTitle(t *testing.T) {
	a := fixture(t, sample)
	for tag, want := range map[string]string{"v1.0-beta.1": `1.0 beta 1 "Alpha"`, "v1.0": `1.0 "Alpha"`, "v2.0": "2.0"} {
		got, err := titleFor(tag, a.names)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", tag, got, err, want)
		}
	}
}

func TestNotesUsesMatchingEntry(t *testing.T) {
	a := fixture(t, sample)
	a.tag = "v1.0-beta.1"
	out, err := notes(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "First thing (#1)") || strings.Contains(out, "Beta two") || !strings.Contains(out, "2026-01-01") {
		t.Errorf("wrong entry:\n%s", out)
	}
	a.tag = "v1.0"
	out, err = notes(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"**Alpha.** Alpha means first.", "Next thing (#9)", "2026-03-03", "ghcr.io/o/r@sha256:abc", "o/r"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestNotesRefusals(t *testing.T) {
	a := fixture(t, "# Changelog\n\n## Unreleased\n\n")
	a.tag = "v1.0"
	if _, err := notes(a); err == nil {
		t.Error("empty Unreleased must be refused")
	}
	a.tag = "bad"
	if _, err := notes(a); err == nil {
		t.Error("bad tag must be refused")
	}
}

func TestCheck(t *testing.T) {
	a := fixture(t, sample)
	if p := check(a.file, a.names, a.noteFile); len(p) != 0 {
		t.Errorf("sample should pass: %v", p)
	}
	for name, text := range map[string]string{
		"no unreleased": "# Changelog\n\n## 1.0 (2026-01-01)\n- x\n",
		"bad heading":   "# Changelog\n\n## Unreleased\n\n## v1.0\n- x\n",
		"no date":       "# Changelog\n\n## Unreleased\n\n## 1.0\n- x\n",
		"duplicate":     "# Changelog\n\n## Unreleased\n\n## 1.0 (2026-01-01)\n- x\n\n## 1.0 (2026-01-01)\n- y\n",
		"empty entry":   "# Changelog\n\n## Unreleased\n\n## 1.0 (2026-01-01)\n",
		"unnamed":       "# Changelog\n\n## Unreleased\n\n## 2.0 (2026-01-01)\n- x\n",
	} {
		b := fixture(t, text)
		if p := check(b.file, b.names, b.noteFile); len(p) == 0 {
			t.Errorf("%s: expected problems", name)
		}
	}
}

func TestRepoChangelogPasses(t *testing.T) {
	if p := check("../../CHANGELOG.md", "../../.github/codenames.json", "../../.github/codename-notes.json"); len(p) != 0 {
		t.Errorf("repository CHANGELOG.md: %v", p)
	}
}
