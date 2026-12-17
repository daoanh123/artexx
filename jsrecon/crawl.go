package jsrecon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Options bound a crawl.
type Options struct {
	MaxScripts int           // JS files to fetch (default 80, max 300)
	MaxBytes   int64         // per file (default 8 MiB)
	Timeout    time.Duration // per request (default 20s)
	Client     *http.Client
	UserAgent  string
	Cookie     string // optional session cookie for authenticated crawling
}

// File is one fetched script or source map.
type File struct {
	URL        string `json:"url"`
	Saved      string `json:"saved,omitempty"` // path relative to the save dir
	Size       int    `json:"size"`
	Status     int    `json:"status"`
	ThirdParty bool   `json:"third_party"`
	SourceMap  string `json:"source_map,omitempty"`  // saved map, relative
	Sources    int    `json:"map_sources,omitempty"` // original files recovered from the map
	Error      string `json:"error,omitempty"`
}

// Report is the crawl result.
type Report struct {
	Target    string     `json:"target"`
	FinalURL  string     `json:"final_url"`
	Files     []File     `json:"files"`
	Endpoints []Endpoint `json:"endpoints"`
	Domains   []string   `json:"domains"`
	Secrets   []Secret   `json:"secrets"`
	Libraries []Library  `json:"libraries"`
	Errors    []string   `json:"errors,omitempty"`
}

var (
	reScriptSrc   = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)`)
	reLinkScript  = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*["']?(?:modulepreload|preload|prefetch)["']?[^>]*\bhref\s*=\s*["']?([^"'\s>]+\.m?js[^"'\s>]*)`)
	reLinkScript2 = regexp.MustCompile(`(?is)<link\b[^>]*\bhref\s*=\s*["']?([^"'\s>]+\.m?js[^"'\s>]*)["']?[^>]*\brel\s*=\s*["']?(?:modulepreload|preload|prefetch)`)
	reInline      = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reChunkRef    = regexp.MustCompile(`["'` + "`" + `]((?:\.{0,2}/)?[A-Za-z0-9_\-./~@]*[A-Za-z0-9_\-~@]\.(?:m?js|chunk\.js))["'` + "`" + `]`)
	reMapURL      = regexp.MustCompile(`//[#@]\s*sourceMappingURL=([^\s'"]+)\s*$`)
	reSafeName    = regexp.MustCompile(`[^A-Za-z0-9._\-]+`)
)

type crawler struct {
	opt      Options
	base     *url.URL
	dir      string
	rep      *Report
	queued   map[string]bool
	queue    []string
	eps      map[string]*Endpoint
	domains  map[string]int
	det      *detector
	secretOK map[string]bool
}

// Crawl fetches target, its scripts (plus chunks they reference and their
// source maps) and writes them under dir/js, dir/maps and dir/sources.
func Crawl(ctx context.Context, target, dir string, opt Options) (*Report, error) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("target must be an http(s) URL")
	}
	if opt.MaxScripts <= 0 {
		opt.MaxScripts = 80
	}
	if opt.MaxScripts > 300 {
		opt.MaxScripts = 300
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 8 << 20
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 20 * time.Second
	}
	if opt.Client == nil {
		opt.Client = &http.Client{}
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	}
	c := &crawler{
		opt: opt, base: u, dir: dir, rep: &Report{Target: u.String()},
		queued: map[string]bool{}, eps: map[string]*Endpoint{}, domains: map[string]int{},
		det: newDetector(), secretOK: map[string]bool{},
	}
	for _, sub := range []string{"js", "maps", "sources"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	body, final, hdr, status, err := c.get(ctx, u.String())
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", u, err)
	}
	c.rep.FinalURL = final.String()
	c.base = final
	c.det.scanHeaders(hdr)
	_ = os.WriteFile(filepath.Join(dir, "index.html"), body, 0o644)
	if status >= 400 {
		c.rep.Errors = append(c.rep.Errors, fmt.Sprintf("page returned HTTP %d", status))
	}
	html := string(body)
	for _, re := range []*regexp.Regexp{reScriptSrc, reLinkScript, reLinkScript2} {
		for _, m := range re.FindAllStringSubmatch(html, -1) {
			c.enqueue(final, m[1])
		}
	}
	for i, m := range reInline.FindAllStringSubmatch(html, -1) {
		if strings.Contains(strings.ToLower(m[1]), "src=") || strings.TrimSpace(m[2]) == "" {
			continue
		}
		c.analyze(fmt.Sprintf("inline#%d", i+1), m[2])
		for _, r := range reChunkRef.FindAllStringSubmatch(m[2], -1) {
			c.enqueue(final, r[1])
		}
	}
	for len(c.queue) > 0 && len(c.rep.Files) < opt.MaxScripts {
		if ctx.Err() != nil {
			c.rep.Errors = append(c.rep.Errors, ctx.Err().Error())
			break
		}
		next := c.queue[0]
		c.queue = c.queue[1:]
		c.fetchScript(ctx, next)
	}
	if len(c.queue) > 0 {
		c.rep.Errors = append(c.rep.Errors, fmt.Sprintf("script limit reached; %d more not fetched", len(c.queue)))
	}
	c.rep.Endpoints = sortedEndpoints(c.eps, 2000)
	c.rep.Domains = sortedKeys(c.domains)
	c.rep.Libraries = c.det.list()
	if c.rep.Secrets == nil {
		c.rep.Secrets = []Secret{}
	}
	return c.rep, nil
}

func (c *crawler) enqueue(from *url.URL, ref string) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") {
		return
	}
	var base = from
	// Webpack / Next chunk paths are relative to the site root, not the script.
	if strings.HasPrefix(ref, "static/") || strings.HasPrefix(ref, "_next/") || strings.HasPrefix(ref, "assets/") {
		base = c.base.ResolveReference(&url.URL{Path: "/"})
	}
	r, err := base.Parse(ref)
	if err != nil || (r.Scheme != "http" && r.Scheme != "https") {
		return
	}
	r.Fragment = ""
	k := r.String()
	if c.queued[k] {
		return
	}
	c.queued[k] = true
	c.queue = append(c.queue, k)
}

func (c *crawler) get(ctx context.Context, raw string) ([]byte, *url.URL, http.Header, int, error) {
	ctx, cancel := context.WithTimeout(ctx, c.opt.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	req.Header.Set("User-Agent", c.opt.UserAgent)
	req.Header.Set("Accept", "*/*")
	if c.opt.Cookie != "" {
		if u, _ := url.Parse(raw); u != nil && sameSite(u, c.base) {
			req.Header.Set("Cookie", c.opt.Cookie)
		}
	}
	resp, err := c.opt.Client.Do(req)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.opt.MaxBytes))
	return body, resp.Request.URL, resp.Header, resp.StatusCode, err
}

func (c *crawler) savePath(sub string, u *url.URL) string {
	p := strings.Trim(path.Clean("/"+u.Path), "/")
	if p == "" || p == "." {
		p = "index.js"
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = reSafeName.ReplaceAllString(s, "_")
		if parts[i] == ".." || parts[i] == "." || parts[i] == "" {
			parts[i] = "_"
		}
	}
	if u.RawQuery != "" {
		parts[len(parts)-1] += "_" + reSafeName.ReplaceAllString(u.RawQuery, "_")
	}
	if len(parts[len(parts)-1]) > 150 {
		parts[len(parts)-1] = parts[len(parts)-1][:150]
	}
	return filepath.Join(append([]string{sub, reSafeName.ReplaceAllString(u.Host, "_")}, parts...)...)
}

func (c *crawler) fetchScript(ctx context.Context, raw string) {
	u, _ := url.Parse(raw)
	f := File{URL: raw, ThirdParty: !sameSite(u, c.base)}
	c.det.scanURL(raw)
	body, final, _, status, err := c.get(ctx, raw)
	f.Status = status
	if err != nil {
		f.Error = err.Error()
		c.rep.Files = append(c.rep.Files, f)
		return
	}
	f.Size = len(body)
	if status >= 400 || len(body) == 0 {
		f.Error = fmt.Sprintf("HTTP %d", status)
		c.rep.Files = append(c.rep.Files, f)
		return
	}
	rel := c.savePath("js", final)
	if err := os.MkdirAll(filepath.Join(c.dir, filepath.Dir(rel)), 0o755); err == nil {
		if os.WriteFile(filepath.Join(c.dir, rel), body, 0o644) == nil {
			f.Saved = rel
		}
	}
	text := string(body)
	if f.ThirdParty || isVendor(raw, text) {
		c.det.scanBody(raw, text) // vendor code: fingerprint only, its URLs are noise
	} else {
		c.analyze(raw, text)
	}
	// Chunks referenced by first-party scripts (webpack, vite, next).
	if !f.ThirdParty {
		for _, r := range reChunkRef.FindAllStringSubmatch(text, -1) {
			ref := r[1]
			if strings.Contains(ref, "node_modules") || strings.HasPrefix(ref, "./node") || len(ref) > 200 {
				continue
			}
			c.enqueue(final, ref)
		}
	}
	// Source map: explicit comment, else the conventional .map next to it.
	mapRef := ""
	tail := text
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	if m := reMapURL.FindStringSubmatch(strings.TrimRight(tail, "\n\r ;")); m != nil && !strings.HasPrefix(m[1], "data:") {
		mapRef = m[1]
	} else if !f.ThirdParty {
		mapRef = path.Base(final.Path) + ".map"
	}
	if mapRef != "" {
		if mu, err := final.Parse(mapRef); err == nil {
			c.fetchMap(ctx, mu, &f)
		}
	}
	c.rep.Files = append(c.rep.Files, f)
}

type sourceMap struct {
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
}

func (c *crawler) fetchMap(ctx context.Context, mu *url.URL, f *File) {
	body, final, _, status, err := c.get(ctx, mu.String())
	if err != nil || status != 200 || len(body) == 0 || body[0] != '{' {
		return
	}
	var sm sourceMap
	if json.Unmarshal(body, &sm) != nil || len(sm.Sources) == 0 {
		return
	}
	rel := c.savePath("maps", final)
	if os.MkdirAll(filepath.Join(c.dir, filepath.Dir(rel)), 0o755) == nil && os.WriteFile(filepath.Join(c.dir, rel), body, 0o644) == nil {
		f.SourceMap = rel
	}
	c.det.scanSourceMap(mu.String(), sm.Sources)
	host := reSafeName.ReplaceAllString(final.Host, "_")
	for i, src := range sm.Sources {
		if i >= len(sm.SourcesContent) || sm.SourcesContent[i] == nil {
			continue
		}
		content := *sm.SourcesContent[i]
		if strings.Contains(src, "node_modules/") {
			continue // third-party code: fingerprinted above, not worth saving
		}
		c.analyze(src, content)
		clean := src
		if i := strings.Index(clean, "://"); i >= 0 {
			clean = clean[i+3:]
		}
		clean = strings.TrimLeft(path.Clean("/"+strings.ReplaceAll(clean, "\\", "/")), "/")
		parts := strings.Split(clean, "/")
		for j, p := range parts {
			parts[j] = reSafeName.ReplaceAllString(p, "_")
			if parts[j] == ".." || parts[j] == "" {
				parts[j] = "_"
			}
		}
		out := filepath.Join(append([]string{c.dir, "sources", host}, parts...)...)
		if os.MkdirAll(filepath.Dir(out), 0o755) == nil && os.WriteFile(out, []byte(content), 0o644) == nil {
			f.Sources++
		}
	}
}

func (c *crawler) analyze(file, body string) {
	findEndpoints(body, c.eps)
	findDomains(body, c.domains)
	c.det.scanBody(file, body)
	for _, s := range findSecrets(file, body) {
		k := s.Kind + s.Masked
		if !c.secretOK[k] {
			c.secretOK[k] = true
			c.rep.Secrets = append(c.rep.Secrets, s)
		}
	}
}
