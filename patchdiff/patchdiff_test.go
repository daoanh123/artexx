package patchdiff

import (
	"strings"
	"testing"
)

const sample = `diff --git a/lib/upload.go b/lib/upload.go
index 1111111..2222222 100644
--- a/lib/upload.go
+++ b/lib/upload.go
@@ -10,7 +10,10 @@ func saveFile(dir, name string, data []byte) error {
-	p := filepath.Join(dir, name)
+	p := filepath.Join(dir, filepath.Clean("/"+name))
+	if !strings.HasPrefix(p, dir) {
+		return errTraversal
+	}
 	return os.WriteFile(p, data, 0o644)
 }
diff --git a/lib/upload_test.go b/lib/upload_test.go
new file mode 100644
--- /dev/null
+++ b/lib/upload_test.go
@@ -0,0 +1,3 @@
+func TestTraversal(t *testing.T) {
+	saveFile("/tmp/x", "../../etc/passwd", nil)
+}
`

func TestParse(t *testing.T) {
	cs, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.Files) != 2 || cs.Files[0].Path != "lib/upload.go" || cs.Files[1].Status != "added" || !cs.Files[1].Test {
		t.Fatalf("files: %+v", cs.Files)
	}
	if cs.Added != 7 || cs.Removed != 1 {
		t.Fatalf("counts +%d -%d", cs.Added, cs.Removed)
	}
	if !strings.Contains(strings.Join(cs.Symbols, ","), "saveFile") {
		t.Fatalf("symbols: %v", cs.Symbols)
	}
	if len(cs.Hints) == 0 || cs.Hints[0].Kind != "path-handling" {
		t.Fatalf("hints: %+v", cs.Hints)
	}
	if u := cs.UnknownSymbols("Root cause: `saveFile` joins `name` without `filepath.Clean`; also `validateUpload()`"); len(u) != 1 || u[0] != "validateUpload" {
		t.Fatalf("unknown: %v", u)
	}
	if md := cs.Markdown(10); !strings.Contains(md, "lib/upload.go") || !strings.Contains(md, "path-handling") {
		t.Fatalf("markdown: %s", md)
	}
	if _, err := Parse("hello"); err == nil {
		t.Fatal("expected error for non-diff")
	}
}
