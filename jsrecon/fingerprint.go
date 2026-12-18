package jsrecon

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Library is a detected third-party library / framework.
type Library struct {
	Name     string   `json:"name"`              // display name
	Package  string   `json:"package,omitempty"` // npm package used to resolve the repository
	Version  string   `json:"version,omitempty"`
	Sources  []string `json:"sources"` // how it was detected
	RepoURL  string   `json:"repo_url,omitempty"`
	Ref      string   `json:"ref,omitempty"` // git tag matching Version, when found
	Resolved bool     `json:"resolved"`      // RepoURL known
}

type libSig struct {
	name, pkg string
	content   []*regexp.Regexp // group 1 = version (optional)
	file      *regexp.Regexp   // matched against script URL; group 1 = version
}

const ver = `([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.]+)?)`

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var libSigs = []libSig{
	{"jQuery", "jquery", []*regexp.Regexp{rx(`/\*!\s*jQuery v` + ver), rx(`jquery:\s*["']` + ver + `["']`)}, rx(`(?i)jquery[.-]` + ver + `(?:\.min)?\.js`)},
	{"jQuery UI", "jquery-ui", []*regexp.Regexp{rx(`/\*!\s*jQuery UI - v` + ver)}, rx(`(?i)jquery-ui[.-]` + ver)},
	{"React", "react", []*regexp.Regexp{rx(`@license React v` + ver), rx(`["']react["'][^;]{0,40}version:\s*["']` + ver), rx(`ReactVersion\s*=\s*["']` + ver)}, rx(`(?i)/react@` + ver)},
	{"React DOM", "react-dom", []*regexp.Regexp{rx(`react-dom\.production\.min\.js[^v]{0,40}v?` + ver), rx(`reconcilerVersion:\s*["']` + ver)}, rx(`(?i)/react-dom@` + ver)},
	{"Vue.js", "vue", []*regexp.Regexp{rx(`Vue\.js v` + ver), rx(`\bversion\s*=\s*["']` + ver + `["'][^;]{0,80}__VUE`)}, rx(`(?i)/vue@` + ver)},
	{"AngularJS", "angular", []*regexp.Regexp{rx(`AngularJS v` + ver), rx(`angular\.version\s*=\s*\{\s*full:\s*["']` + ver)}, rx(`(?i)angular(?:js)?[/@.-]` + ver + `/angular(?:\.min)?\.js`)},
	{"Angular", "@angular/core", []*regexp.Regexp{rx(`new\s+\w+\(["']` + ver + `["']\)[^;]{0,40}ng-version`), rx(`ng-version["']?,\s*["']?` + ver)}, nil},
	{"Lodash", "lodash", []*regexp.Regexp{rx(`@license\s*\n?\s*\*?\s*Lodash(?:\s*\(Custom Build\))? (?:lodash\.com/license \| )?` + ver), rx(`Lodash[\s\S]*?\bVERSION\s*=\s*["']` + ver)}, rx(`(?i)lodash[.@/-]` + ver)},
	{"Underscore.js", "underscore", []*regexp.Regexp{rx(`(?m)^//\s+Underscore\.js ` + ver)}, rx(`(?i)underscore[.@/-]` + ver)},
	{"Moment.js", "moment", []*regexp.Regexp{rx(`//! moment\.js\s*\n?(?://! )?version\s*:\s*` + ver), rx(`hooks\.version\s*=\s*["']` + ver)}, rx(`(?i)moment[.@/-]` + ver)},
	{"Bootstrap", "bootstrap", []*regexp.Regexp{rx(`Bootstrap v` + ver)}, rx(`(?i)bootstrap[.@/-]` + ver)},
	{"Axios", "axios", []*regexp.Regexp{rx(`axios v` + ver), rx(`VERSION\s*=\s*["']` + ver + `["'][^;]{0,120}axios`)}, rx(`(?i)axios[.@/-]` + ver)},
	{"DOMPurify", "dompurify", []*regexp.Regexp{rx(`DOMPurify ` + ver), rx(`purify\.version\s*=\s*["']` + ver)}, rx(`(?i)dompurify[.@/-]` + ver)},
	{"Handlebars", "handlebars", []*regexp.Regexp{rx(`handlebars v` + ver), rx(`VERSION\s*=\s*["']` + ver + `["'][^;]{0,60}COMPILER_REVISION`)}, rx(`(?i)handlebars[.@/-]` + ver)},
	{"Knockout", "knockout", []*regexp.Regexp{rx(`Knockout JavaScript library v` + ver)}, rx(`(?i)knockout[.@/-]` + ver)},
	{"Ember.js", "ember-source", []*regexp.Regexp{rx(`@version\s+` + ver + `[\s\S]{0,200}Ember`)}, rx(`(?i)ember[.@/-]` + ver)},
	{"Backbone.js", "backbone", []*regexp.Regexp{rx(`Backbone\.js ` + ver), rx(`Backbone\.VERSION\s*=\s*["']` + ver)}, rx(`(?i)backbone[.@/-]` + ver)},
	{"Svelte", "svelte", []*regexp.Regexp{rx(`svelte/internal|__svelte`)}, rx(`(?i)/svelte@` + ver)},
	{"Next.js", "next", []*regexp.Regexp{rx(`/_next/static/`), rx(`next/dist/`), rx(`window\.next\s*=\s*\{\s*version:\s*["']` + ver)}, rx(`/_next/static/`)},
	{"Nuxt", "nuxt", []*regexp.Regexp{rx(`__NUXT__`), rx(`/_nuxt/`)}, rx(`/_nuxt/`)},
	{"Socket.IO", "socket.io-client", []*regexp.Regexp{rx(`Socket\.IO v` + ver)}, rx(`(?i)socket\.io[.@/-]` + ver)},
	{"Highcharts", "highcharts", []*regexp.Regexp{rx(`Highcharts JS v` + ver)}, rx(`(?i)highcharts[.@/-]` + ver)},
	{"Chart.js", "chart.js", []*regexp.Regexp{rx(`Chart\.js v` + ver)}, rx(`(?i)chart(?:\.js)?[.@/-]` + ver)},
	{"TinyMCE", "tinymce", []*regexp.Regexp{rx(`TinyMCE version ` + ver), rx(`tinymce\.majorVersion`)}, rx(`(?i)tinymce[.@/-]` + ver)},
	{"CKEditor", "ckeditor4", []*regexp.Regexp{rx(`CKEDITOR\.version\s*=\s*["']` + ver)}, rx(`(?i)ckeditor[.@/-]` + ver)},
	{"pdf.js", "pdfjs-dist", []*regexp.Regexp{rx(`pdfjsVersion\s*=\s*["']` + ver)}, rx(`(?i)pdf(?:js)?[.@/-]` + ver)},
	{"Swagger UI", "swagger-ui-dist", []*regexp.Regexp{rx(`swagger-ui`), rx(`SwaggerUIBundle`)}, rx(`(?i)swagger-ui[.@/-]` + ver)},
	{"Prototype", "prototype", []*regexp.Regexp{rx(`Prototype JavaScript framework, version ` + ver)}, nil},
	{"Dojo", "dojo", []*regexp.Regexp{rx(`dojo\.version\s*=\s*\{\s*major:\s*([0-9]+)`)}, rx(`(?i)dojo[.@/-]` + ver)},
	{"Mustache.js", "mustache", []*regexp.Regexp{rx(`mustache\.version\s*=\s*["']` + ver)}, rx(`(?i)mustache[.@/-]` + ver)},
	{"Marked", "marked", []*regexp.Regexp{rx(`marked v` + ver)}, rx(`(?i)/marked@` + ver)},
	{"Webpack", "webpack", []*regexp.Regexp{rx(`webpackChunk|__webpack_require__`)}, nil},
}

// CDN paths that spell the npm package and version out.
var (
	reCDNnpm   = rx(`(?i)(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh|cdn\.skypack\.dev)/((?:@[a-z0-9._\-]+/)?[a-z0-9._\-]+)@` + ver)
	reCDNJS    = rx(`(?i)cdnjs\.cloudflare\.com/ajax/libs/([a-z0-9._\-]+)/` + ver + `/`)
	reNodeMods = rx(`(?:^|/)node_modules/((?:@[a-z0-9._\-]+/)?[a-z0-9._\-]+)/`)
)

type detector struct {
	libs map[string]*Library // by package or name
}

func newDetector() *detector { return &detector{libs: map[string]*Library{}} }

func (d *detector) add(name, pkg, version, source string) {
	key := pkg
	if key == "" {
		key = strings.ToLower(name)
	}
	l := d.libs[key]
	if l == nil {
		l = &Library{Name: name, Package: pkg}
		d.libs[key] = l
	}
	if version != "" && (l.Version == "" || len(version) > len(l.Version)) {
		l.Version = version
	}
	for _, s := range l.Sources {
		if s == source {
			return
		}
	}
	if len(l.Sources) < 6 {
		l.Sources = append(l.Sources, source)
	}
}

func (d *detector) scanURL(u string) {
	for _, s := range libSigs {
		if s.file == nil {
			continue
		}
		if m := s.file.FindStringSubmatch(u); m != nil {
			v := ""
			if len(m) > 1 {
				v = m[1]
			}
			d.add(s.name, s.pkg, v, "url: "+trunc(u, 120))
		}
	}
	if m := reCDNnpm.FindStringSubmatch(u); m != nil {
		d.add(m[1], strings.ToLower(m[1]), m[2], "cdn: "+trunc(u, 120))
	}
	if m := reCDNJS.FindStringSubmatch(u); m != nil {
		d.add(m[1], strings.ToLower(m[1]), m[2], "cdnjs: "+trunc(u, 120))
	}
}

func (d *detector) scanBody(file, body string) {
	head := body
	for _, s := range libSigs {
		for _, re := range s.content {
			if m := re.FindStringSubmatch(head); m != nil {
				v := ""
				if len(m) > 1 {
					v = m[1]
				}
				d.add(s.name, s.pkg, v, "content: "+trunc(file, 100))
				break
			}
		}
	}
}

// scanSourceMap records packages bundled from node_modules (no version).
func (d *detector) scanSourceMap(file string, sources []string) {
	seen := map[string]bool{}
	for _, s := range sources {
		if m := reNodeMods.FindStringSubmatch(s); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			name := m[1]
			for _, sig := range libSigs {
				if sig.pkg == name {
					name = sig.name
				}
			}
			d.add(name, strings.ToLower(m[1]), "", "sourcemap: "+trunc(file, 100))
		}
	}
}

func (d *detector) scanHeaders(h http.Header) {
	for _, k := range []string{"X-Powered-By", "Server", "X-AspNet-Version", "X-Generator"} {
		if v := h.Get(k); v != "" {
			name, version, _ := strings.Cut(v, "/")
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if m := rx(`^` + ver).FindStringSubmatch(strings.TrimSpace(version)); m != nil {
				version = m[1]
			} else {
				version = ""
			}
			pkg := ""
			if strings.EqualFold(name, "Express") {
				pkg = "express"
			} else if strings.EqualFold(name, "Next.js") {
				pkg = "next"
			}
			d.add(name, pkg, version, "header "+k+": "+trunc(v, 80))
		}
	}
}

func (d *detector) list() []Library {
	out := make([]Library, 0, len(d.libs))
	for _, l := range d.libs {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Version != "") != (out[j].Version != "") {
			return out[i].Version != ""
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var reBanner = rx(`^\s*/\*[!*]\s*(?:@license\s+)?[A-Za-z][\w.\- ]{1,40}\s+v?[0-9]+\.[0-9]+`)

// isVendor reports whether a same-site script is a bundled third-party library
// (matched by file name or licence banner); its strings are not the target's.
func isVendor(u, body string) bool {
	for _, s := range libSigs {
		if s.file != nil && s.pkg != "next" && s.pkg != "nuxt" && s.file.MatchString(u) {
			return true
		}
	}
	return reBanner.MatchString(body) && !strings.Contains(body[:min(len(body), 400)], "webpack")
}
