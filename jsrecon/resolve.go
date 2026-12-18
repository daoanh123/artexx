package jsrecon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Packages whose npm metadata does not point at the code worth auditing.
var knownRepos = map[string]string{
	"angular":         "https://github.com/angular/angular.js",
	"@angular/core":   "https://github.com/angular/angular",
	"jquery":          "https://github.com/jquery/jquery",
	"jquery-ui":       "https://github.com/jquery/jquery-ui",
	"react":           "https://github.com/facebook/react",
	"react-dom":       "https://github.com/facebook/react",
	"vue":             "https://github.com/vuejs/core",
	"next":            "https://github.com/vercel/next.js",
	"nuxt":            "https://github.com/nuxt/nuxt",
	"ckeditor4":       "https://github.com/ckeditor/ckeditor4",
	"tinymce":         "https://github.com/tinymce/tinymce",
	"pdfjs-dist":      "https://github.com/mozilla/pdf.js",
	"swagger-ui-dist": "https://github.com/swagger-api/swagger-ui",
	"ember-source":    "https://github.com/emberjs/ember.js",
	"express":         "https://github.com/expressjs/express",
}

// registryURL is a var so tests can point it at a fake registry.
var registryURL = "https://registry.npmjs.org/"

var reGitHub = regexp.MustCompile(`github\.com[/:]([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?(?:[/#].*)?$`)

// RepoForPackage returns the GitHub repository of an npm package.
func RepoForPackage(ctx context.Context, client *http.Client, pkg string) string {
	if r, ok := knownRepos[pkg]; ok {
		return r
	}
	if pkg == "" || strings.ContainsAny(pkg, " ?#") {
		return ""
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if !regexp.MustCompile(`^(@[a-z0-9._\-]+/)?[a-z0-9._\-]+$`).MatchString(pkg) {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registryURL+strings.Replace(pkg, "/", "%2f", 1)+"/latest", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var meta struct {
		Repository json.RawMessage `json:"repository"`
		Homepage   string          `json:"homepage"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if json.Unmarshal(b, &meta) != nil {
		return ""
	}
	var repo string
	var obj struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(meta.Repository, &obj) == nil && obj.URL != "" {
		repo = obj.URL
	} else {
		_ = json.Unmarshal(meta.Repository, &repo)
	}
	for _, cand := range []string{repo, meta.Homepage} {
		if strings.HasPrefix(cand, "github:") {
			cand = "github.com/" + strings.TrimPrefix(cand, "github:")
		} else if cand != "" && !strings.Contains(cand, ":") && strings.Count(cand, "/") == 1 {
			cand = "github.com/" + cand
		}
		if m := reGitHub.FindStringSubmatch(cand); m != nil {
			return "https://github.com/" + m[1] + "/" + m[2]
		}
	}
	return ""
}

// TagForVersion finds the git tag of version in repo (git ls-remote, no API quota).
func TagForVersion(ctx context.Context, repo, pkg, version string) string {
	if version == "" || repo == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--tags", "--refs", repo+".git")
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	tags := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if _, ref, ok := strings.Cut(line, "\trefs/tags/"); ok {
			tags[strings.TrimSpace(ref)] = true
		}
	}
	short := pkg
	if i := strings.LastIndex(short, "/"); i >= 0 {
		short = short[i+1:]
	}
	for _, cand := range []string{"v" + version, version, pkg + "@" + version, short + "@" + version, short + "-" + version, short + "-v" + version, "release-" + version} {
		if tags[cand] {
			return cand
		}
	}
	return ""
}

// Resolve fills RepoURL / Ref for each library.
func Resolve(ctx context.Context, client *http.Client, libs []Library) []Library {
	for i := range libs {
		l := &libs[i]
		if l.Package == "" || l.Package == "webpack" {
			continue
		}
		l.RepoURL = RepoForPackage(ctx, client, l.Package)
		l.Resolved = l.RepoURL != ""
		if l.Resolved && l.Version != "" {
			l.Ref = TagForVersion(ctx, l.RepoURL, l.Package, l.Version)
		}
	}
	return libs
}
