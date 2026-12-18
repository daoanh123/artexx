package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cskwork/scopeweaver/locale"
)

func withKnowledgeDir(t *testing.T, dir string) {
	t.Helper()
	prev := knowledgeDirFn
	knowledgeDirFn = func() string { return dir }
	t.Cleanup(func() { knowledgeDirFn = prev })
}

func TestRenderKnowledgeBaseEmptyWhenNotInstalled(t *testing.T) {
	withKnowledgeDir(t, filepath.Join(t.TempDir(), "missing"))
	if got := renderKnowledgeBase(locale.En); got != "" {
		t.Fatalf("missing dir must add nothing, got %q", got)
	}
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "README.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(empty, ".cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	withKnowledgeDir(t, empty)
	if got := renderKnowledgeBase(locale.En); got != "" {
		t.Fatalf("dir with only files/hidden dirs must add nothing, got %q", got)
	}
}

func TestRenderKnowledgeBaseListsCollections(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"hacktricks", "PayloadsAllTheThings", ".git"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linked := t.TempDir()
	if err := os.Symlink(linked, filepath.Join(root, "nuclei-templates")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	withKnowledgeDir(t, root)
	got := renderKnowledgeBase(locale.En)
	if !strings.Contains(got, "Collections: PayloadsAllTheThings, hacktricks, nuclei-templates\n") {
		t.Fatalf("collections not listed in order: %q", got)
	}
	if strings.Contains(got, ".git") {
		t.Fatalf("hidden directory leaked: %q", got)
	}
	if strings.Count(got, root) != 2 {
		t.Fatalf("root path should appear in header and rg example: %q", got)
	}
	if ko := renderKnowledgeBase(locale.Ko); !strings.Contains(ko, "오프라인 지식 베이스") {
		t.Fatalf("korean translation missing: %q", ko)
	}
}

func TestKnowledgeCollectionsCapped(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < maxKnowledgeCollections+3; i++ {
		if err := os.Mkdir(filepath.Join(root, "c"+string(rune('A'+i))), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	withKnowledgeDir(t, root)
	if got := renderKnowledgeBase(locale.En); !strings.Contains(got, "… (+3)") {
		t.Fatalf("expected overflow marker, got %q", got)
	}
}
