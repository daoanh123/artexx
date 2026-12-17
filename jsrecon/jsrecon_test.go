package jsrecon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCrawl(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Powered-By", "Express")
		_, _ = w.Write([]byte(`<html><script src="/static/js/main.abc.js"></script><script src="/vendor/jquery-3.4.1.min.js"></script>
<script>window.cfg={apiKey:"AIzaSyA1234567890abcdefghijklmnopqrstuv"};fetch("/api/v1/inline")</script></html>`))
	})
	mux.HandleFunc("/static/js/main.abc.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`!function(){var u="/api/v2/users/{id}";fetch("https://internal.example.org/graphql");import("static/js/42.chunk.js");var s="AKIAABCDEFGHIJKLMNOP";}();
//# sourceMappingURL=main.abc.js.map`))
	})
	mux.HandleFunc("/static/js/main.abc.js.map", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":3,"sources":["webpack:///./src/App.js","webpack:///./node_modules/lodash/lodash.js","webpack:///../../etc/passwd"],"sourcesContent":["const admin = '/api/admin/secret-panel';","/* lodash */",null]}`))
	})
	mux.HandleFunc("/static/js/42.chunk.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`(self.webpackChunk=self.webpackChunk||[]).push([[42],{1:function(){var x="/rest/orders";/** @license React v17.0.2 */}}]);`))
	})
	mux.HandleFunc("/vendor/jquery-3.4.1.min.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`/*! jQuery v3.4.1 | (c) JS Foundation */ var noisy="/vendor/internal/path";`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	rep, err := Crawl(context.Background(), srv.URL+"/", dir, Options{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	eps := map[string]bool{}
	for _, e := range rep.Endpoints {
		eps[e.Value] = true
	}
	for _, want := range []string{"/api/v1/inline", "/api/v2/users/{id}", "https://internal.example.org/graphql", "/rest/orders", "/api/admin/secret-panel"} {
		if !eps[want] {
			t.Errorf("missing endpoint %s in %v", want, rep.Endpoints)
		}
	}
	kinds := map[string]bool{}
	for _, s := range rep.Secrets {
		kinds[s.Kind] = true
		if strings.Contains(s.Masked, "ABCDEFGHIJKLMNOP") {
			t.Error("secret not masked")
		}
	}
	if !kinds["aws-access-key"] || !kinds["google-api-key"] {
		t.Errorf("secrets %+v", rep.Secrets)
	}
	libs := map[string]string{}
	for _, l := range rep.Libraries {
		libs[l.Package] = l.Version
	}
	if libs["jquery"] != "3.4.1" || libs["react"] != "17.0.2" || libs["express"] == "x" {
		t.Errorf("libs %+v", rep.Libraries)
	}
	if _, ok := libs["lodash"]; !ok {
		t.Errorf("source-map package missing: %+v", rep.Libraries)
	}
	if !contains(rep.Domains, "internal.example.org") {
		t.Errorf("domains %v", rep.Domains)
	}
	// Recovered original source is saved, traversal in map paths stays inside dir.
	found := false
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if strings.HasSuffix(p, filepath.Join("src", "App.js")) {
			found = true
		}
		if !strings.HasPrefix(p, dir) {
			t.Errorf("escaped: %s", p)
		}
		return nil
	})
	if !found {
		t.Error("App.js not recovered from source map")
	}
	if eps["/vendor/internal/path"] {
		t.Error("third-party vendor URLs must not be extracted as endpoints")
	}
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func TestRepoForPackage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/axios/latest":
			_, _ = w.Write([]byte(`{"repository":{"type":"git","url":"git+https://github.com/axios/axios.git"}}`))
		case "/@scope%2fpkg/latest":
			_, _ = w.Write([]byte(`{"repository":"github:owner/pkg"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := registryURL
	registryURL = srv.URL + "/"
	defer func() { registryURL = old }()
	ctx := context.Background()
	if got := RepoForPackage(ctx, srv.Client(), "axios"); got != "https://github.com/axios/axios" {
		t.Errorf("axios: %q", got)
	}
	if got := RepoForPackage(ctx, srv.Client(), "@scope/pkg"); got != "https://github.com/owner/pkg" {
		t.Errorf("scoped: %q", got)
	}
	if got := RepoForPackage(ctx, srv.Client(), "react"); got != "https://github.com/facebook/react" {
		t.Errorf("known: %q", got)
	}
	if got := RepoForPackage(ctx, srv.Client(), "../etc"); got != "" {
		t.Errorf("bad name: %q", got)
	}
}

func TestCrawlRejectsNonHTTP(t *testing.T) {
	if _, err := Crawl(context.Background(), "file:///etc/passwd", t.TempDir(), Options{}); err == nil {
		t.Fatal("want error")
	}
}
