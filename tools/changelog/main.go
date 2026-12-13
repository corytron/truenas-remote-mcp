// Command changelog checks CHANGELOG.md and writes a GitHub release's title
// and notes from it (design §9.3).
//
//	changelog check [-file CHANGELOG.md]
//	changelog title -tag v1.0-beta.1          prints: 1.0 beta 1 "Codename"
//	changelog notes -tag v1.0-beta.1 -date 2026-12-13 -image ghcr.io/o/r -digest sha256:... -repo o/r
//
// The entry for a tag is the "## X.Y (date)" or "## X.Y beta N (date)" section
// with that title; when the file has none, the "## Unreleased" section is used.
// Standard library only. Exit 1 when a check fails or the notes cannot be built.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type entry struct {
	title string // "1.0", "1.0 beta 1" or "Unreleased"
	date  string
	body  string
}

var (
	tagRe     = regexp.MustCompile(`^v(\d+\.\d+)(?:-beta\.(\d+))?$`)
	headingRe = regexp.MustCompile(`^## (\d+\.\d+(?: beta \d+)?)(?: \((\d{4}-\d{2}-\d{2})\))?$`)
	xyRe      = regexp.MustCompile(`^\d+\.\d+`)
)

// tagTitle maps a tag to its version title and X.Y: v1.0-beta.1 -> "1.0 beta 1", "1.0".
func tagTitle(tag string) (title, xy string, pre bool, err error) {
	m := tagRe.FindStringSubmatch(tag)
	if m == nil {
		return "", "", false, fmt.Errorf("tag %q is not vX.Y or vX.Y-beta.N", tag)
	}
	if m[2] != "" {
		return m[1] + " beta " + m[2], m[1], true, nil
	}
	return m[1], m[1], false, nil
}

// parse splits the changelog into the Unreleased entry and the release entries.
func parse(text string) (unreleased entry, entries []entry, problems []string) {
	var cur *entry
	var buf []string
	seen := map[string]bool{}
	flush := func() {
		if cur == nil {
			return
		}
		cur.body = strings.TrimSpace(strings.Join(buf, "\n"))
		if cur.title == "Unreleased" {
			unreleased = *cur
		} else {
			entries = append(entries, *cur)
		}
		cur, buf = nil, nil
	}
	hasUnreleased := false
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "## ") {
			flush()
			switch m := headingRe.FindStringSubmatch(line); {
			case line == "## Unreleased":
				if hasUnreleased || len(entries) > 0 {
					problems = append(problems, fmt.Sprintf("line %d: Unreleased must come once, first", i+1))
				}
				hasUnreleased = true
				cur = &entry{title: "Unreleased"}
			case m != nil:
				if seen[m[1]] {
					problems = append(problems, fmt.Sprintf("line %d: %s appears twice", i+1, m[1]))
				}
				seen[m[1]] = true
				if m[2] == "" {
					problems = append(problems, fmt.Sprintf("line %d: %s has no (YYYY-MM-DD) date", i+1, m[1]))
				}
				cur = &entry{title: m[1], date: m[2]}
			default:
				problems = append(problems, fmt.Sprintf("line %d: heading %q is not Unreleased, X.Y (date) or X.Y beta N (date)", i+1, line))
				cur = &entry{title: "?"}
			}
			continue
		}
		if cur != nil {
			buf = append(buf, line)
		}
	}
	flush()
	if !hasUnreleased {
		problems = append(problems, "no \"## Unreleased\" entry")
	}
	for _, e := range entries {
		if e.body == "" {
			problems = append(problems, e.title+" has no content")
		}
	}
	return
}

func readJSONMap(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

func check(file, names, notes string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		return []string{err.Error()}
	}
	_, entries, problems := parse(string(b))
	cn, err := readJSONMap(names)
	if err != nil {
		return append(problems, err.Error())
	}
	nn, err := readJSONMap(notes)
	if err != nil {
		return append(problems, err.Error())
	}
	// The notes file is keyed by codename, not by X.Y.
	known := map[string]bool{}
	for k, name := range cn {
		known[name] = true
		if strings.TrimSpace(nn[name]) == "" {
			problems = append(problems, fmt.Sprintf("codename %q (%s) has no codename note", name, k))
		}
	}
	for name := range nn {
		if !known[name] {
			problems = append(problems, fmt.Sprintf("codename note for %q has no codename", name))
		}
	}
	for _, e := range entries {
		if _, ok := cn[xyRe.FindString(e.title)]; !ok {
			problems = append(problems, fmt.Sprintf("%s has no codename in %s (a release without one is allowed only before it is named)", e.title, names))
		}
	}
	sort.Strings(problems)
	return problems
}

func titleFor(tag, names string) (string, error) {
	title, xy, _, err := tagTitle(tag)
	if err != nil {
		return "", err
	}
	cn, err := readJSONMap(names)
	if err != nil {
		return "", err
	}
	if name := cn[xy]; name != "" {
		return fmt.Sprintf("%s %q", title, name), nil
	}
	return title, nil
}

type notesArgs struct {
	tag, date, image, digest, repo         string
	file, names, noteFile, release, prerel string
}

func notes(a notesArgs) (string, error) {
	title, xy, pre, err := tagTitle(a.tag)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(a.file)
	if err != nil {
		return "", err
	}
	unreleased, entries, problems := parse(string(b))
	if len(problems) > 0 {
		return "", fmt.Errorf("%s does not pass check: %s", a.file, problems[0])
	}
	body, date := unreleased.body, a.date
	for _, e := range entries {
		if e.title == title {
			body, date = e.body, e.date
		}
	}
	if body == "" {
		return "", fmt.Errorf("no changelog entry for %s and Unreleased is empty", title)
	}
	cn, err := readJSONMap(a.names)
	if err != nil {
		return "", err
	}
	nn, err := readJSONMap(a.noteFile)
	if err != nil {
		return "", err
	}
	codename := cn[xy]
	note := nn[codename]
	if note != "" && codename != "" {
		note = fmt.Sprintf("**%s.** %s", codename, note)
	}
	tpl := a.release
	if pre {
		tpl = a.prerel
	}
	t, err := os.ReadFile(tpl)
	if err != nil {
		return "", err
	}
	out := strings.NewReplacer(
		"{codename_note}", note, "{codename}", codename, "{version}", title,
		"{tag}", a.tag, "{date}", date, "{changes}", body,
		"{image}", a.image, "{digest}", a.digest, "{repo}", a.repo,
	).Replace(string(t))
	if !strings.Contains(string(t), "{changes}") {
		return "", errors.New("template " + tpl + " has no {changes}")
	}
	return strings.TrimLeft(out, "\n"), nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: changelog check|title|notes [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	var a notesArgs
	fs.StringVar(&a.file, "file", "CHANGELOG.md", "changelog file")
	fs.StringVar(&a.names, "codenames", ".github/codenames.json", "codenames file")
	fs.StringVar(&a.noteFile, "codename-notes", ".github/codename-notes.json", "codename notes file")
	fs.StringVar(&a.release, "template", ".github/release-notes.md", "release template")
	fs.StringVar(&a.prerel, "prerelease-template", ".github/prerelease-notes.md", "prerelease template")
	fs.StringVar(&a.tag, "tag", "", "release tag, vX.Y or vX.Y-beta.N")
	fs.StringVar(&a.date, "date", "", "date used when the entry has none (YYYY-MM-DD)")
	fs.StringVar(&a.image, "image", "", "image name without tag")
	fs.StringVar(&a.digest, "digest", "", "image digest, sha256:...")
	fs.StringVar(&a.repo, "repo", "", "owner/name")
	_ = fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "check":
		if p := check(a.file, a.names, a.noteFile); len(p) > 0 {
			fmt.Fprintln(os.Stderr, strings.Join(p, "\n"))
			os.Exit(1)
		}
		fmt.Println("CHANGELOG.md: ok")
	case "title":
		t, err := titleFor(a.tag, a.names)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(t)
	case "notes":
		out, err := notes(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(out)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}
