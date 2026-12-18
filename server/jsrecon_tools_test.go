package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSReconAgentTool(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/v1/users/"+id);var k="AKIAABCDEFGHIJKLMNOP";`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	s := &Server{m: &Manager{dir: t.TempDir()}, ctx: context.Background()}
	tools := s.reconTools()
	if len(tools) != 6 || tools[0].Name() != "js_recon" || tools[1].Name() != "start_framework_zeroday_hunt" {
		t.Fatalf("unexpected tools")
	}
	in, _ := json.Marshal(map[string]any{"url": site.URL + "/"})
	res, err := tools[0].Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res)
	var got struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(raw, &got)
	text := string(raw)
	for _, c := range got.Content {
		text += c.Text
	}
	for _, want := range []string{"recon_id", "/api/v1/users/", "recovered_sources", "hypotheses", "hunt-idor"} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary missing %q: %s", want, text)
		}
	}
	// The run is recorded so it also shows on the JS recon page.
	entries, _ := os.ReadDir(filepath.Join(s.m.dir, jsReconDirName))
	if len(entries) != 1 {
		t.Fatalf("want 1 recon record, got %d", len(entries))
	}
	rec, err := s.loadJSRecon(entries[0].Name())
	if err != nil || rec.Status != reconDone || rec.Endpoints == 0 {
		t.Fatalf("record: %+v %v", rec, err)
	}
	// Bad repo URLs are refused before anything is cloned.
	bad, _ := tools[1].Call(context.Background(), json.RawMessage(`{"repo_url":"https://example.com/x"}`), nil)
	if b, _ := json.Marshal(bad); !strings.Contains(string(b), "not a GitHub repository") {
		t.Fatalf("expected refusal, got %s", b)
	}
}
