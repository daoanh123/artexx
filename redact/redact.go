// Package redact scrubs credential-style strings from text that leaves the
// platform (finding exports and platform reports). Ported from cain-agent's
// redact.py: each credential becomes <REDACTED:type:sha256[:8]>, so the same
// secret always maps to the same placeholder (correlatable, never readable).
// Stored findings are never modified; redaction happens on the way out.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

type pattern struct {
	name string
	re   *regexp.Regexp
	// group is the submatch holding the secret; 0 = whole match. Text before
	// it inside the match (e.g. "Bearer ", "password=") is kept.
	group    int
	examples map[string]bool
}

var awsExamples = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE": true, "ASIAIOSFODNN7EXAMPLE": true,
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
}

var patterns = []pattern{
	{name: "pem_private_key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`)},
	{name: "aws_ak", re: regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), group: 1, examples: awsExamples},
	{name: "aws_sk", re: regexp.MustCompile(`(?i)(?:secret[_\-\s]?(?:access[_\-\s]?)?key|aws_secret)["']?[:\s=]+["']?([A-Za-z0-9/+=]{40})\b`), group: 1, examples: awsExamples},
	{name: "aliyun_ak", re: regexp.MustCompile(`\b(LTAI[0-9A-Za-z]{12,})\b`), group: 1},
	{name: "tencent_ak", re: regexp.MustCompile(`\b(AKID[0-9A-Za-z]{13,})\b`), group: 1},
	{name: "gcp_api_key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})\b`), group: 1},
	{name: "github_token", re: regexp.MustCompile(`\b((?:gh[pousr]_[A-Za-z0-9]{36,})|github_pat_[A-Za-z0-9_]{50,})\b`), group: 1},
	{name: "slack_token", re: regexp.MustCompile(`\b(xox[abposr]-[A-Za-z0-9\-]{10,})\b`), group: 1},
	{name: "stripe_key", re: regexp.MustCompile(`\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b`), group: 1},
	{name: "api_key", re: regexp.MustCompile(`\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,})\b`), group: 1, examples: map[string]bool{"sk-XXXXXXXXXXXXXXXXXXXX": true}},
	{name: "jwt", re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})`), group: 1},
	{name: "bearer", re: regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9_\-\.=+/]{16,})`), group: 1},
	{name: "cookie", re: regexp.MustCompile(`(?im)^(?:Cookie|Set-Cookie):[ \t]*([^\r\n]{16,})`), group: 1},
	{name: "password", re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|client[_\-]?secret)["']?\s*[:=]\s*["']?([^\s"',;&<>]{8,})`), group: 1},
}

// placeholder strings must not be redacted again on a second pass.
var placeholderRe = regexp.MustCompile(`<REDACTED:[a-z_]+:[0-9a-f]{8}>`)

func placeholder(kind, secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "<REDACTED:" + kind + ":" + hex.EncodeToString(sum[:4]) + ">"
}

// Text returns s with every recognised credential replaced. Existing
// placeholders are left untouched, so Text is idempotent.
func Text(s string) string {
	if s == "" {
		return s
	}
	for _, p := range patterns {
		s = applyOutsidePlaceholders(s, func(part string) string { return p.apply(part) })
	}
	return s
}

func applyOutsidePlaceholders(s string, f func(string) string) string {
	locs := placeholderRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return f(s)
	}
	var b strings.Builder
	last := 0
	for _, l := range locs {
		b.WriteString(f(s[last:l[0]]))
		b.WriteString(s[l[0]:l[1]])
		last = l[1]
	}
	b.WriteString(f(s[last:]))
	return b.String()
}

func (p pattern) apply(s string) string {
	return p.re.ReplaceAllStringFunc(s, func(m string) string {
		if p.group == 0 {
			return placeholder(p.name, m)
		}
		sub := p.re.FindStringSubmatchIndex(m)
		if sub == nil || sub[2*p.group] < 0 {
			return m
		}
		secret := m[sub[2*p.group]:sub[2*p.group+1]]
		if p.examples[secret] || isPlaceholderish(secret) {
			return m
		}
		return m[:sub[2*p.group]] + placeholder(p.name, secret) + m[sub[2*p.group+1]:]
	})
}

// isPlaceholderish skips obvious template values (xxxx, ****, ${VAR}, <token>)
// so documentation and masked values stay readable.
func isPlaceholderish(v string) bool {
	if strings.ContainsAny(v[:1], "$<{*") {
		return true
	}
	l := strings.ToLower(v)
	for _, w := range []string{"xxxx", "****", "example", "changeme", "your_", "redacted", "placeholder"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
