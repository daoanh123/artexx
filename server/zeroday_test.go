package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cskwork/scopeweaver/locale"
)

func TestParseGitHubRepo(t *testing.T) {
	for _, tc := range []struct{ in, url, ref string }{
		{"https://github.com/acme/widget", "https://github.com/acme/widget.git", ""},
		{"https://github.com/acme/widget.git", "https://github.com/acme/widget.git", ""},
		{"github.com/acme/widget/", "https://github.com/acme/widget.git", ""},
		{"acme/widget", "https://github.com/acme/widget.git", ""},
		{"https://github.com/acme/widget/tree/release/1.2", "https://github.com/acme/widget.git", "release/1.2"},
	} {
		u, _, _, ref, ok := parseGitHubRepo(tc.in)
		if !ok || u != tc.url || ref != tc.ref {
			t.Errorf("%q: got %q %q %v", tc.in, u, ref, ok)
		}
	}
	for _, bad := range []string{
		"", "http://github.com/a/b", "https://gitlab.com/a/b", "https://evil.com/github.com/a/b",
		"https://user:pw@github.com/a/b", "https://github.com:8443/a/b", "https://github.com/a",
		"https://github.com/a/b/blob/main/x.go", "file:///etc/passwd", "https://github.com/-a/b c",
		"ext::sh -c id", "https://github.com/a/..",
	} {
		if _, _, _, _, ok := parseGitHubRepo(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidGitRef(t *testing.T) {
	for _, ok := range []string{"", "main", "v1.2.3", "release/2024", "feat_x-1"} {
		if !validGitRef(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"--upload-pack=x", "-b", "a..b", "a b", "x.lock", "a/", "a;id", strings.Repeat("a", 201)} {
		if validGitRef(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestClassifyArtifact(t *testing.T) {
	pk := []byte("PK\x03\x04rest")
	tarHead := make([]byte, 512)
	copy(tarHead[257:], "ustar")
	for _, tc := range []struct {
		name string
		head []byte
		want string
	}{
		{"app.apk", pk, "android"},
		{"lib.jar", pk, "java"},
		{"App.ipa", pk, "ios"},
		{"src.zip", pk, "zip"},
		{"classes.dex", []byte("dex\n035\x00"), "dex"},
		{"src.tar.gz", []byte{0x1f, 0x8b, 8}, "tar.gz"},
		{"src.tar", tarHead, "tar"},
		{"Setup.exe", []byte("MZ\x90\x00"), "pe"},
		{"server", []byte("\x7fELF\x02"), "elf"},
		{"Main.class", []byte{0xca, 0xfe, 0xba, 0xbe}, "java"},
		{"m.wasm", []byte("\x00asm\x01"), "wasm"},
		{"app.asar", []byte{4, 0, 0, 0}, "asar"},
		{"x.bin", []byte("hello"), "unknown"},
	} {
		if got := classifyArtifact(tc.name, tc.head); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
}

func TestUnzipSafeRejectsEscapesAndLinks(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "a.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"ok/file.txt": "hi", "../escape.txt": "x", "/abs.txt": "y"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	h := &zip.FileHeader{Name: "link"}
	h.SetMode(os.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(h)
	_, _ = w.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "out")
	if err := unzipSafe(archive, root); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "ok/file.txt")); err != nil || string(b) != "hi" {
		t.Fatalf("regular entry missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.txt")); err == nil {
		t.Fatal("zip slip escaped the root")
	}
	if _, err := os.Lstat(filepath.Join(root, "link")); err == nil {
		t.Fatal("symlink materialized")
	}
}

func TestUntarSafeGzip(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(h *tar.Header, body string) {
		h.Size = int64(len(body))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	add(&tar.Header{Name: "src/main.go", Mode: 0o644, Typeflag: tar.TypeReg}, "package main")
	add(&tar.Header{Name: "../../evil", Mode: 0o644, Typeflag: tar.TypeReg}, "x")
	add(&tar.Header{Name: "lnk", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}, "")
	_ = tw.Close()
	_ = gz.Close()
	archive := filepath.Join(dir, "a.tar.gz")
	_ = os.WriteFile(archive, buf.Bytes(), 0o644)
	root := filepath.Join(dir, "out")
	if err := untarSafe(archive, root, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "src/main.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "lnk")); err == nil {
		t.Fatal("symlink materialized")
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
		t.Fatal("tar slip escaped")
	}
}

func TestPrepareArtifactUnpacksZipWithoutTools(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("app/index.js")
	_, _ = w.Write([]byte("eval(req.query.x)"))
	_ = zw.Close()
	in := filepath.Join(dir, "input", "src.zip")
	_ = os.MkdirAll(filepath.Dir(in), 0o755)
	_ = os.WriteFile(in, buf.Bytes(), 0o644)
	steps := prepareArtifact(t.Context(), "zip", in, dir)
	if len(steps) != 1 || !steps[0].OK || steps[0].Kind != "unpack" {
		t.Fatalf("steps: %+v", steps)
	}
	if _, err := os.Stat(filepath.Join(dir, "source", "app", "index.js")); err != nil {
		t.Fatal(err)
	}
	// An ELF has no automatic decompiler: a TODO step, not an error.
	steps = prepareArtifact(t.Context(), "elf", in, dir)
	if len(steps) != 1 || steps[0].OK || !strings.Contains(steps[0].Detail, "app-reverse-engineering") {
		t.Fatalf("elf steps: %+v", steps)
	}
}

func TestZeroDayBriefStatesLocalOnlyRulesAndPaths(t *testing.T) {
	h := &zeroDayHunt{Name: "acme/widget", Platform: "hackerone", Notes: "focus on the upload API",
		Source: zeroDaySource{Kind: "github", RepoURL: "https://github.com/acme/widget"},
		Steps:  []zeroDayStep{{Kind: "clone", Detail: "https://github.com/acme/widget", OK: true}}}
	brief := zeroDayBrief(h, "/work/zeroday/zd-1")
	for _, want := range []string{
		"/work/zeroday/zd-1", "HackerOne layout", "focus on the upload API", "report_finding",
		"locally", "Never send PoC or exploit traffic", "Do not publish anything", "[ok] clone",
		"elite-0day-researcher",
	} {
		if !strings.Contains(brief, want) {
			t.Errorf("brief missing %q", want)
		}
	}
	cs := zeroDayConstraints("/work/zeroday/zd-1")
	deny := 0
	for _, c := range cs {
		if c[0] == "deny" {
			deny++
		}
	}
	if deny < 2 {
		t.Fatal("hunt must carry local-only and no-disclosure deny constraints")
	}
}

func zeroDayTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{m: &Manager{dir: t.TempDir()}}
}

func zeroDayForm(t *testing.T, fields map[string]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "/api/zeroday/hunts", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

func TestZeroDayCreateRejectsBadInput(t *testing.T) {
	s := zeroDayTestServer(t)
	for _, tc := range []struct {
		fields map[string]string
		want   string
	}{
		{map[string]string{"source": "ftp"}, "Choose a source"},
		{map[string]string{"source": "github", "repo_url": "https://gitlab.com/a/b"}, "GitHub repository"},
		{map[string]string{"source": "github", "repo_url": "a/b", "ref": "--upload-pack=id"}, "branch or tag"},
		{map[string]string{"source": "github", "repo_url": "a/b", "platform": "myspace"}, "report platform"},
		{map[string]string{"source": "upload"}, "Missing upload file"},
	} {
		w := httptest.NewRecorder()
		s.zeroDayCreate(w, zeroDayForm(t, tc.fields))
		if w.Code != 400 || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%v: %d %s", tc.fields, w.Code, w.Body.String())
		}
	}
	if entries, _ := os.ReadDir(s.zeroDayRoot()); len(entries) != 0 {
		t.Fatal("rejected requests must not leave hunts behind")
	}
}

func TestZeroDayListAndGet(t *testing.T) {
	s := zeroDayTestServer(t)
	w := httptest.NewRecorder()
	s.zeroDayList(w, httptest.NewRequest("GET", "/api/zeroday/hunts", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"hunts":[]`) || !strings.Contains(w.Body.String(), "hackerone") {
		t.Fatalf("empty list: %s", w.Body.String())
	}
	older := &zeroDayHunt{ID: newZeroDayID(time.Unix(1, 0)), Name: "old", Status: huntFailed, CreatedAt: time.Unix(1, 0)}
	newer := &zeroDayHunt{ID: newZeroDayID(time.Unix(2, 0)), Name: "new", Status: huntRunning, TaskID: "7", CreatedAt: time.Unix(2, 0)}
	for _, h := range []*zeroDayHunt{older, newer} {
		if err := s.saveZeroDayHunt(h); err != nil {
			t.Fatal(err)
		}
	}
	w = httptest.NewRecorder()
	s.zeroDayList(w, httptest.NewRequest("GET", "/api/zeroday/hunts", nil))
	var resp struct{ Hunts []zeroDayHunt }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Hunts) != 2 || resp.Hunts[0].Name != "new" {
		t.Fatalf("list order: %v %s", err, w.Body.String())
	}
	r := httptest.NewRequest("GET", "/api/zeroday/hunts/x", nil)
	r.SetPathValue("id", newer.ID)
	w = httptest.NewRecorder()
	s.zeroDayGet(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"task_id": "7"`) && !strings.Contains(w.Body.String(), `"task_id":"7"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	r.SetPathValue("id", "../../etc")
	w = httptest.NewRecorder()
	s.zeroDayGet(w, r)
	if w.Code != 404 {
		t.Fatalf("traversal id: %d", w.Code)
	}
}

func TestZeroDayMessageCatalogCoverage(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "zeroday.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		index := -1
		switch fn := c.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "writeErr" {
				index = 2
			}
		case *ast.SelectorExpr:
			if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "locale" && fn.Sel.Name == "Errorf" {
				index = 0
			}
		}
		if index < 0 || len(c.Args) <= index {
			return true
		}
		lit, ok := c.Args[index].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		key, _ := strconv.Unquote(lit.Value)
		if err := locale.ValidateTextTranslations([]string{key}); err != nil {
			t.Errorf("%q: %v", key, err)
		}
		count++
		return true
	})
	if count < 8 {
		t.Fatalf("only %d messages checked", count)
	}
}
