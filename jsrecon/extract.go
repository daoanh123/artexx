// Package jsrecon crawls a web target's JavaScript (and source maps), extracts
// endpoints, domains and likely secrets for hunting, and fingerprints the
// third-party libraries / frameworks it ships, with versions, so they can be
// pulled locally for 0-day research.
package jsrecon

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Secret is a likely credential found in JavaScript. Value is masked.
type Secret struct {
	Kind   string `json:"kind"`
	Masked string `json:"masked"`
	File   string `json:"file"`
}

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"aws-access-key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"aliyun-access-key", regexp.MustCompile(`\bLTAI[0-9A-Za-z]{12,24}\b`)},
	{"tencent-secret-id", regexp.MustCompile(`\bAKID[0-9A-Za-z]{13,40}\b`)},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"github-token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{60,90}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[abposr]-[0-9A-Za-z\-]{10,72}\b`)},
	{"slack-webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+`)},
	{"stripe-secret", regexp.MustCompile(`\b(sk|rk)_live_[0-9A-Za-z]{20,99}\b`)},
	{"private-key", regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY`)},
	{"jwt", regexp.MustCompile(`\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b`)},
	{"generic-secret", regexp.MustCompile(`(?i)["']?(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|secret[_-]?key|app[_-]?secret|password)["']?\s*[:=]\s*["']([^"'\s]{12,120})["']`)},
}

// Masks everything but a short prefix/suffix so the report is shareable.
func mask(s string) string {
	if len(s) <= 10 {
		return s[:2] + strings.Repeat("*", len(s)-2)
	}
	return s[:6] + strings.Repeat("*", 6) + s[len(s)-4:]
}

var placeholderSecret = regexp.MustCompile(`(?i)^(x+|\*+|your|example|placeholder|undefined|null|test|changeme|xxx)`)

func findSecrets(file, body string) []Secret {
	var out []Secret
	seen := map[string]bool{}
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllStringSubmatch(body, 20) {
			v := m[0]
			if len(m) > 1 && m[len(m)-1] != "" {
				v = m[len(m)-1]
			}
			if p.kind == "generic-secret" && (placeholderSecret.MatchString(v) || strings.ContainsAny(v, "{}()$<>")) {
				continue
			}
			if p.kind == "private-key" {
				v = "-----BEGIN PRIVATE KEY"
			}
			k := p.kind + v
			if seen[k] {
				continue
			}
			seen[k] = true
			ms := mask(v)
			if p.kind == "private-key" {
				ms = v
			}
			out = append(out, Secret{Kind: p.kind, Masked: ms, File: file})
		}
	}
	return out
}

var (
	reQuoted     = regexp.MustCompile("[\"'`]((?:https?:)?//[^\"'`\\s<>]{3,300}|/[A-Za-z0-9_\\-.~%]+(?:/[A-Za-z0-9_\\-.~%:{}$]*)*(?:\\?[^\"'`\\s<>]{0,200})?)[\"'`]")
	reStaticExt  = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|css|map|mp4|mp3|webm)(\?|$)`)
	reAPIish     = regexp.MustCompile(`(?i)/(api|v[0-9]+|graphql|rest|rpc|ajax|admin|auth|oauth|login|user|account|internal|service|gateway)\b`)
	reFullDomain = regexp.MustCompile(`(?i)\b(?:https?:)?//([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)`)
)

// Endpoint is a path or URL referenced from JavaScript.
type Endpoint struct {
	Value string `json:"value"`
	API   bool   `json:"api"` // looks like an API route
	Count int    `json:"count"`
}

func findEndpoints(body string, into map[string]*Endpoint) {
	for _, m := range reQuoted.FindAllStringSubmatch(body, -1) {
		v := m[1]
		if strings.HasPrefix(v, "//") && len(v) < 6 || reStaticExt.MatchString(v) || strings.Count(v, "/") < 1 {
			continue
		}
		if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && len(v) < 3 {
			continue
		}
		if strings.Contains(v, "/node_modules/") || strings.HasPrefix(v, "/*") {
			continue
		}
		e := into[v]
		if e == nil {
			e = &Endpoint{Value: v, API: reAPIish.MatchString(v)}
			into[v] = e
		}
		e.Count++
	}
}

func findDomains(body string, into map[string]int) {
	for _, m := range reFullDomain.FindAllStringSubmatch(body, -1) {
		d := strings.ToLower(m[1])
		if strings.HasSuffix(d, ".js") || strings.HasSuffix(d, ".css") || !strings.Contains(d, ".") {
			continue
		}
		tld := d[strings.LastIndex(d, ".")+1:]
		if len(tld) < 2 || strings.Trim(tld, "0123456789") == "" {
			continue
		}
		into[d]++
	}
}

func sortedEndpoints(m map[string]*Endpoint, limit int) []Endpoint {
	out := make([]Endpoint, 0, len(m))
	for _, e := range m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].API != out[j].API {
			return out[i].API
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameSite(a, b *url.URL) bool {
	ha, hb := strings.ToLower(a.Hostname()), strings.ToLower(b.Hostname())
	if ha == hb {
		return true
	}
	base := func(h string) string {
		parts := strings.Split(h, ".")
		if len(parts) <= 2 {
			return h
		}
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return base(ha) == base(hb)
}
