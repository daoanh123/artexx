// Package patchdiff turns a security patch (unified diff) into a structured
// change set for 1-day → variant hunting, after cain-agent's patchdiff:
// the fix tells you the root cause; the same pattern elsewhere is a 0-day.
package patchdiff

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Hunk struct {
	OldStart int      `json:"old_start"`
	NewStart int      `json:"new_start"`
	Context  string   `json:"context,omitempty"` // enclosing function from the @@ header
	Added    []string `json:"added"`
	Removed  []string `json:"removed"`
}

type File struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Status  string `json:"status"` // modified | added | deleted | renamed
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Test    bool   `json:"test"` // test/spec file: shows how the bug is triggered
	Hunks   []Hunk `json:"hunks"`
}

type ChangeSet struct {
	Files   []File   `json:"files"`
	Added   int      `json:"added"`
	Removed int      `json:"removed"`
	Symbols []string `json:"symbols"` // functions touched (from hunk headers and definitions)
	Hints   []Hint   `json:"hints"`   // security-relevant changes in added lines
}

type Hint struct {
	Kind string `json:"kind"`
	File string `json:"file"`
	Line string `json:"line"`
}

var (
	hunkRe  = regexp.MustCompile(`^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@ ?(.*)$`)
	funcRe  = regexp.MustCompile(`(?:func\s+(?:\([^)]*\)\s*)?|def\s+|function\s+|fn\s+|sub\s+|(?:public|private|protected|static|async)\s+(?:[\w<>\[\],]+\s+)*)([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	cFuncRe = regexp.MustCompile(`^[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;]*$`)
	testRe  = regexp.MustCompile(`(?i)(^|/)(tests?|spec|__tests__|testdata)/|_test\.\w+$|\.test\.\w+$|\.spec\.\w+$|Test\w*\.java$`)
)

var hintRules = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"bounds-check", regexp.MustCompile(`(?i)\b(len|size|length|count|capacity)\b.*(<|>|<=|>=)|\b(overflow|out of range|outofbounds|max_?len)\b`)},
	{"null-check", regexp.MustCompile(`(?i)(==|!=|is not|is)\s*(nil|null|none|nullptr|undefined)\b`)},
	{"input-validation", regexp.MustCompile(`(?i)\b(valid(ate|ation)?|sanitiz|whitelist|allowlist|denylist|blacklist|reject|strict)\w*`)},
	{"escaping", regexp.MustCompile(`(?i)\b(escape|encode|quote|htmlspecialchars|bleach|dompurify|markupsafe)\w*`)},
	{"path-handling", regexp.MustCompile(`(?i)(\.\./|path\.(clean|normalize|resolve)|filepath\.(clean|rel)|realpath|canonical|traversal|zip ?slip)`)},
	{"authz", regexp.MustCompile(`(?i)\b(auth\w*|permission|is_?admin|role|owner|acl|csrf|forbidden|unauthori[sz]ed|access_?denied)\b`)},
	{"injection-sink", regexp.MustCompile(`(?i)\b(exec|eval|system|popen|spawn|shell|query|raw_?sql|template|deserializ|unpickle|yaml\.load|readobject)\w*`)},
	{"crypto", regexp.MustCompile(`(?i)\b(constant_?time|compare_?digest|hmac|nonce|random|csprng|timing)\b`)},
	{"resource-limit", regexp.MustCompile(`(?i)\b(timeout|limit|max_?depth|recursion|ratelimit|throttle)\b`)},
	{"concurrency", regexp.MustCompile(`(?i)\b(mutex|lock|unlock|atomic|race|synchronized)\b`)},
}

// Parse reads standard unified diff output (git diff / diff -u).
func Parse(diff string) (*ChangeSet, error) {
	if !strings.Contains(diff, "\n+++ ") && !strings.HasPrefix(diff, "+++ ") && !strings.Contains(diff, "diff --git ") {
		return nil, errors.New("not a unified diff")
	}
	cs := &ChangeSet{Files: []File{}, Symbols: []string{}, Hints: []Hint{}}
	var cur *File
	var hunk *Hunk
	flushHunk := func() {
		if cur != nil && hunk != nil {
			cur.Hunks = append(cur.Hunks, *hunk)
		}
		hunk = nil
	}
	flushFile := func() {
		flushHunk()
		if cur != nil && cur.Path != "" {
			cs.Files = append(cs.Files, *cur)
		}
		cur = nil
	}
	lines := strings.Split(strings.ReplaceAll(diff, "\r\n", "\n"), "\n")
	for i, ln := range lines {
		switch {
		case strings.HasPrefix(ln, "diff --git "):
			flushFile()
			cur = &File{Status: "modified", Hunks: []Hunk{}}
			if parts := strings.SplitN(strings.TrimPrefix(ln, "diff --git "), " b/", 2); len(parts) == 2 {
				cur.OldPath, cur.Path = strings.TrimPrefix(parts[0], "a/"), parts[1]
			}
		case strings.HasPrefix(ln, "--- ") && hunk == nil:
			if cur == nil {
				cur = &File{Status: "modified", Hunks: []Hunk{}}
			}
			p := cleanPath(strings.TrimPrefix(ln, "--- "))
			if p == "/dev/null" {
				cur.Status = "added"
			} else {
				cur.OldPath = strings.TrimPrefix(p, "a/")
			}
		case strings.HasPrefix(ln, "+++ ") && hunk == nil:
			if cur == nil {
				return nil, fmt.Errorf("line %d: +++ without ---", i+1)
			}
			p := cleanPath(strings.TrimPrefix(ln, "+++ "))
			if p == "/dev/null" {
				cur.Status = "deleted"
				cur.Path = cur.OldPath
			} else {
				cur.Path = strings.TrimPrefix(p, "b/")
			}
		case strings.HasPrefix(ln, "rename from "), strings.HasPrefix(ln, "rename to "):
			if cur != nil {
				cur.Status = "renamed"
			}
		case strings.HasPrefix(ln, "Binary files "):
			// binary changes carry no reviewable lines
		case strings.HasPrefix(ln, "@@"):
			if cur == nil {
				return nil, fmt.Errorf("line %d: hunk outside a file", i+1)
			}
			m := hunkRe.FindStringSubmatch(ln)
			if m == nil {
				return nil, fmt.Errorf("line %d: bad hunk header", i+1)
			}
			flushHunk()
			o, _ := strconv.Atoi(m[1])
			n, _ := strconv.Atoi(m[2])
			hunk = &Hunk{OldStart: o, NewStart: n, Context: strings.TrimSpace(m[3]), Added: []string{}, Removed: []string{}}
		case hunk != nil && strings.HasPrefix(ln, "+"):
			hunk.Added = append(hunk.Added, ln[1:])
			cur.Added++
		case hunk != nil && strings.HasPrefix(ln, "-"):
			hunk.Removed = append(hunk.Removed, ln[1:])
			cur.Removed++
		}
	}
	flushFile()
	if len(cs.Files) == 0 {
		return nil, errors.New("diff contains no file changes")
	}
	syms := map[string]bool{}
	for i := range cs.Files {
		f := &cs.Files[i]
		f.Test = testRe.MatchString(f.Path)
		cs.Added += f.Added
		cs.Removed += f.Removed
		for _, h := range f.Hunks {
			for _, s := range symbolsIn(h.Context) {
				syms[s] = true
			}
			for _, l := range append(append([]string{}, h.Added...), h.Removed...) {
				for _, s := range symbolsIn(l) {
					syms[s] = true
				}
			}
			if f.Test {
				continue
			}
			for _, l := range h.Added {
				t := strings.TrimSpace(l)
				if t == "" || len(cs.Hints) >= 200 {
					continue
				}
				for _, r := range hintRules {
					if r.re.MatchString(t) {
						cs.Hints = append(cs.Hints, Hint{Kind: r.kind, File: f.Path, Line: truncate(t, 200)})
						break
					}
				}
			}
		}
	}
	for s := range syms {
		cs.Symbols = append(cs.Symbols, s)
	}
	sort.Strings(cs.Symbols)
	return cs, nil
}

func symbolsIn(s string) []string {
	var out []string
	for _, m := range funcRe.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	if len(out) == 0 {
		if m := cFuncRe.FindStringSubmatch(strings.TrimSpace(s)); m != nil && !isKeyword(m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

func isKeyword(s string) bool {
	switch s {
	case "if", "for", "while", "switch", "return", "sizeof", "catch", "else", "do", "case":
		return true
	}
	return false
}

func cleanPath(p string) string {
	if i := strings.IndexByte(p, '\t'); i >= 0 {
		p = p[:i]
	}
	return strings.TrimSpace(p)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// UnknownSymbols returns the identifiers a root-cause statement names (in
// backticks) that the patch never touches: a deterministic hallucination
// check for LLM-written root causes, as in cain-agent's validate_predicate.
func (cs *ChangeSet) UnknownSymbols(statement string) []string {
	known := map[string]bool{}
	for _, s := range cs.Symbols {
		known[s] = true
	}
	text := ""
	for _, f := range cs.Files {
		text += f.Path + "\n"
		for _, h := range f.Hunks {
			text += h.Context + "\n" + strings.Join(h.Added, "\n") + "\n" + strings.Join(h.Removed, "\n") + "\n"
		}
	}
	var unknown []string
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(statement, -1) {
		name := strings.TrimSuffix(strings.TrimSpace(m[1]), "()")
		if name == "" || known[name] || strings.Contains(text, name) {
			continue
		}
		unknown = append(unknown, name)
	}
	return unknown
}

var noiseRe = regexp.MustCompile(`(?i)(\.(md|txt|rst|json|ya?ml|lock|toml|ini|cfg|svg|png|jpg|gif|map|min\.js)$|(^|/)(\.[^/]+|docs?|dist|vendor|external|third_party|node_modules|build|AUTHORS[^/]*|CHANGELOG[^/]*|LICENSE[^/]*)(/|$))`)

// ranked orders files for review: code with security hints first, then
// other code, then tests (they show the trigger), then docs/config/build noise.
func (cs *ChangeSet) ranked() []File {
	hints := map[string]int{}
	for _, h := range cs.Hints {
		hints[h.File]++
	}
	score := func(f File) int {
		switch {
		case noiseRe.MatchString(f.Path):
			return 0
		case f.Test:
			return 1
		case hints[f.Path] > 0:
			return 3
		}
		return 2
	}
	out := append([]File(nil), cs.Files...)
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := score(out[i]), score(out[j])
		if si != sj {
			return si > sj
		}
		return hints[out[i].Path] > hints[out[j].Path]
	})
	return out
}

// Markdown renders a compact summary for briefs and agent context.
func (cs *ChangeSet) Markdown(maxFiles int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d files changed, +%d/-%d lines.\n\n", len(cs.Files), cs.Added, cs.Removed)
	for i, f := range cs.ranked() {
		if i >= maxFiles {
			fmt.Fprintf(&b, "- … %d more files in changeset.json\n", len(cs.Files)-maxFiles)
			break
		}
		tag := ""
		if f.Test {
			tag = " (test: shows the trigger)"
		}
		ctx := []string{}
		for _, h := range f.Hunks {
			if h.Context != "" && len(ctx) < 4 {
				ctx = append(ctx, h.Context)
			}
		}
		fmt.Fprintf(&b, "- %s [%s +%d/-%d]%s", f.Path, f.Status, f.Added, f.Removed, tag)
		if len(ctx) > 0 {
			fmt.Fprintf(&b, " — in: %s", strings.Join(ctx, " | "))
		}
		b.WriteString("\n")
	}
	if len(cs.Hints) > 0 {
		b.WriteString("\nSecurity-relevant added lines:\n\n")
		for i, h := range cs.Hints {
			if i >= 25 {
				break
			}
			fmt.Fprintf(&b, "- [%s] %s: `%s`\n", h.Kind, h.File, strings.ReplaceAll(h.Line, "`", "'"))
		}
	}
	return b.String()
}
