package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cskwork/scopeweaver/patchdiff"
)

const maxPatchDiffBytes = 4 << 20

// preparePatchDiff fetches the fixed version into the shallow clone, writes
// patch/patch.diff and patch/changeset.json, and leaves source/ checked out at
// the vulnerable version. When no explicit vulnerable ref was given, the patch
// ref is treated as the fixing commit and its parent is the vulnerable version.
func preparePatchDiff(parent context.Context, h *zeroDayHunt, huntDir string) []zeroDayStep {
	var steps []zeroDayStep
	add := func(kind, detail string, ok bool) {
		steps = append(steps, zeroDayStep{At: time.Now().UTC(), Kind: kind, Detail: detail, OK: ok})
	}
	src := filepath.Join(huntDir, "source")
	ctx, cancel := context.WithTimeout(parent, zeroDayCloneTimeout)
	defer cancel()
	git := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{
			"-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "credential.helper=",
		}, args...)...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true", "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1")
		return cmd.Output()
	}
	if out, err := git("fetch", "--depth", "2", "--no-tags", "origin", h.Source.PatchRef); err != nil {
		add("patch", fmt.Sprintf("git fetch %s failed: %v %s", h.Source.PatchRef, err, truncateRunes(string(out), 500)), false)
		return steps
	}
	from, to := "HEAD", "FETCH_HEAD"
	if h.Source.Ref == "" {
		from = "FETCH_HEAD^"
		if out, err := git("-c", "advice.detachedHead=false", "checkout", "--detach", "FETCH_HEAD^"); err != nil {
			add("patch", fmt.Sprintf("checkout parent of %s failed (fetch the parent manually): %v %s", h.Source.PatchRef, err, truncateRunes(string(out), 500)), false)
			return steps
		}
	}
	diff, err := git("diff", "--no-color", "--no-ext-diff", from, to)
	if err != nil {
		add("patch", fmt.Sprintf("git diff failed: %v", err), false)
		return steps
	}
	if len(diff) > maxPatchDiffBytes {
		diff = diff[:maxPatchDiffBytes]
	}
	dir := filepath.Join(huntDir, "patch")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		add("patch", err.Error(), false)
		return steps
	}
	_ = os.WriteFile(filepath.Join(dir, "patch.diff"), diff, 0o644)
	cs, err := patchdiff.Parse(string(diff))
	if err != nil {
		add("patch", "patch/patch.diff written, but it could not be parsed: "+err.Error(), false)
		return steps
	}
	if b, err := json.MarshalIndent(cs, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "changeset.json"), b, 0o644)
	}
	_ = os.WriteFile(filepath.Join(dir, "SUMMARY.md"), []byte(cs.Markdown(40)), 0o644)
	add("patch", fmt.Sprintf("patch/patch.diff: %d files, +%d/-%d, %d security hints", len(cs.Files), cs.Added, cs.Removed, len(cs.Hints)), true)
	return steps
}

func patchDiffBrief(huntDir string) string {
	var b strings.Builder
	b.WriteString("\n## Patch-diff (1-day → variant hunting)\n\n")
	fmt.Fprintf(&b, "The security fix is in %s/patch/patch.diff (structured: changeset.json; summary below). source/ is the vulnerable version.\n\n", huntDir)
	if md, err := os.ReadFile(filepath.Join(huntDir, "patch", "SUMMARY.md")); err == nil {
		b.Write(md)
		b.WriteString("\n")
	}
	b.WriteString(`Work this order before the general method:
1. Root cause. From the diff alone, write the exact root-cause predicate (which input reaches which sink without which check). Name functions in backticks and call check_patch_root_cause with it: every symbol must exist in the patch, otherwise rewrite it.
2. Reproduce the 1-day. Build source/ (vulnerable) locally and write a PoC in poc/1day/ that the fix blocks. This proves you understood the bug.
3. Variants. Search the whole codebase for the same pattern (sibling handlers, other callers of the patched function, copy-pasted code, the same sink with a different source). Each unpatched variant is a 0-day candidate.
4. Incomplete fix. Check the fixed version for bypasses of the new check (encoding, alternate paths, other entry points).
`)
	return b.String()
}
