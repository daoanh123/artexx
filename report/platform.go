package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
)

// Platform-style Markdown exports.
//
// Each style lays a finding out the way a well-known bug bounty or issue
// platform expects a submission, so the file can be pasted straight into
// that platform's report form. Platform reports are written in English
// because the platforms' triage teams and field names are English.
//
// Stored finding content is never rewritten: the summary, evidence, linked
// traffic and the detailed report are placed into the platform's sections.
// When the detailed report already has a matching section (for example
// "## Impact" or "## Remediation") that section is lifted into the
// platform's slot; otherwise a short placeholder tells the author what the
// platform expects there.

// PlatformStyle identifies a Markdown layout.
type PlatformStyle string

const (
	StyleDefault   PlatformStyle = ""
	StyleHackerOne PlatformStyle = "hackerone"
	StyleBugcrowd  PlatformStyle = "bugcrowd"
	StyleIntigriti PlatformStyle = "intigriti"
	StyleYesWeHack PlatformStyle = "yeswehack"
	StyleImmunefi  PlatformStyle = "immunefi"
	StyleGitHub    PlatformStyle = "github"
	StyleGitLab    PlatformStyle = "gitlab"
	StyleJira      PlatformStyle = "jira"
)

// PlatformInfo describes one style for listings and validation.
type PlatformInfo struct {
	ID   PlatformStyle `json:"id"`
	Name string        `json:"name"`
}

// Platforms lists every non-default style in display order.
var Platforms = []PlatformInfo{
	{StyleHackerOne, "HackerOne"},
	{StyleBugcrowd, "Bugcrowd"},
	{StyleIntigriti, "Intigriti"},
	{StyleYesWeHack, "YesWeHack"},
	{StyleImmunefi, "Immunefi"},
	{StyleGitHub, "GitHub Security Advisory"},
	{StyleGitLab, "GitLab issue"},
	{StyleJira, "Jira (Markdown)"},
}

// ParsePlatformStyle accepts "", "default" or a known platform id.
func ParsePlatformStyle(s string) (PlatformStyle, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "default" || s == "scopeweaver" {
		return StyleDefault, true
	}
	for _, p := range Platforms {
		if string(p.ID) == s {
			return p.ID, true
		}
	}
	return StyleDefault, false
}

func platformName(style PlatformStyle) string {
	for _, p := range Platforms {
		if p.ID == style {
			return p.Name
		}
	}
	return "ScopeWeaver"
}

// PlatformFindingsMarkdown renders every finding in one file for the style.
// Findings are separated by horizontal rules so each block can be copied
// into its own submission.
func PlatformFindingsMarkdown(style PlatformStyle, fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	fmt.Fprintf(&b, "<!-- %s-style vulnerability reports · %d finding(s) · generated %s -->\n\n",
		platformName(style), len(items), generatedAt.Format("2006-01-02 15:04:05"))
	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}
	for i, f := range items {
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		b.WriteString(PlatformFindingMarkdown(style, f, generatedAt))
	}
	return b.String()
}

// PlatformFindingMarkdown renders a single finding for the style.
func PlatformFindingMarkdown(style PlatformStyle, f *db.DBFinding, generatedAt time.Time) string {
	v := newPlatformView(f)
	switch style {
	case StyleHackerOne:
		return renderHackerOne(v)
	case StyleBugcrowd:
		return renderBugcrowd(v)
	case StyleIntigriti:
		return renderIntigriti(v)
	case StyleYesWeHack:
		return renderYesWeHack(v)
	case StyleImmunefi:
		return renderImmunefi(v)
	case StyleGitHub:
		return renderGitHub(v)
	case StyleGitLab:
		return renderGitLab(v)
	case StyleJira:
		return renderJira(v)
	}
	return SingleFindingMarkdown(f, generatedAt, locale.En)
}

// platformView is the finding reduced to the fields platforms ask for.
type platformView struct {
	f           *db.DBFinding
	title       string
	severity    string // Critical/High/Medium/Low/None
	weakness    string // vulnerability class as stored
	cwe         string // "CWE-89: SQL Injection" when the class is recognised
	endpoint    string // first linked request, "GET https://…"
	asset       string // host of the first linked request
	summary     string
	evidence    string
	details     string // detailed report minus the lifted sections
	steps       string
	impact      string
	remediation string
	references  string
}

func newPlatformView(f *db.DBFinding) platformView {
	v := platformView{
		f:        f,
		title:    findingTitle(f, locale.En),
		severity: platformSeverity(f.Severity),
		weakness: strings.TrimSpace(f.VulnClass),
		summary:  strings.TrimSpace(f.Summary),
		evidence: strings.TrimSpace(f.Evidence),
	}
	v.cwe = guessCWE(f.VulnClass + " " + f.Name)
	if len(f.TrafficBindings) > 0 {
		s := f.TrafficBindings[0].Snapshot
		v.endpoint = strings.TrimSpace(s.Method + " " + s.URL)
		v.asset = hostOf(s.URL)
	}
	sections, rest := splitReportSections(f.Report)
	v.steps = sections["steps"]
	v.impact = sections["impact"]
	v.remediation = sections["remediation"]
	v.references = sections["references"]
	if sections["summary"] != "" && v.summary == "" {
		v.summary = sections["summary"]
	}
	v.details = nestHeadings(rest, 4)
	return v
}

// nestHeadings drops a leading document title and shifts the remaining
// headings so the shallowest one sits at minLevel, keeping the stored report
// nested under the platform's own section headings. Fenced code is untouched.
func nestHeadings(md string, minLevel int) string {
	lines := strings.Split(md, "\n")
	shallowest := 0
	inFence := false
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if m := headingRe.FindStringSubmatch(ln); m != nil {
			if len(m[1]) == 1 {
				lines[i] = "\x00" // document title; the platform supplies its own
				continue
			}
			if shallowest == 0 || len(m[1]) < shallowest {
				shallowest = len(m[1])
			}
		}
	}
	shift := 0
	if shallowest > 0 && shallowest < minLevel {
		shift = minLevel - shallowest
	}
	out := make([]string, 0, len(lines))
	inFence = false
	for _, ln := range lines {
		if ln == "\x00" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inFence = !inFence
		} else if !inFence && shift > 0 {
			if m := headingRe.FindStringSubmatch(ln); m != nil {
				l := len(m[1]) + shift
				if l > 6 {
					l = 6
				}
				ln = strings.Repeat("#", l) + " " + m[2]
			}
		}
		out = append(out, ln)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func platformSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	}
	return "None"
}

// bugcrowdPriority maps severity onto Bugcrowd's P1–P5 scale.
func bugcrowdPriority(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "P1"
	case "high":
		return "P2"
	case "medium":
		return "P3"
	case "low":
		return "P4"
	}
	return "P5"
}

func hostOf(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	return u
}

// --- report section lifting ---

var headingRe = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*\s*$`)

var sectionKeywords = []struct {
	key   string
	words []string
}{
	{"steps", []string{"steps to reproduce", "reproduction", "reproduce", "proof of concept", "poc", "exploitation", "walkthrough", "재현", "复现", "重現", "再現", "pasos"}},
	{"impact", []string{"impact", "risk", "business impact", "영향", "影响", "影響", "impacto"}},
	{"remediation", []string{"remediation", "recommendation", "mitigation", "fix", "solution", "possible fixes", "조치", "대응", "修复", "修復", "建议", "対策", "修正", "mitigación", "recomendación"}},
	{"references", []string{"references", "reference", "supporting material", "참고", "参考", "referencias"}},
	{"summary", []string{"summary", "overview", "description", "개요", "概述", "摘要", "概要", "resumen"}},
}

func classifyHeading(h string) string {
	h = strings.ToLower(strings.Trim(h, " *_:`#0123456789.)"))
	for _, s := range sectionKeywords {
		for _, w := range s.words {
			if h == w || strings.HasPrefix(h, w+" ") || strings.HasPrefix(h, w+":") || strings.HasSuffix(h, " "+w) {
				return s.key
			}
		}
	}
	return ""
}

// splitReportSections lifts recognised top-level sections out of a stored
// Markdown report. It returns the lifted sections by key and the report
// with those sections removed. Fenced code blocks are never split.
func splitReportSections(report string) (map[string]string, string) {
	out := map[string]string{}
	report = strings.TrimSpace(report)
	if report == "" {
		return out, ""
	}
	lines := strings.Split(report, "\n")

	// Find the shallowest heading level below the document title.
	level := 0
	inFence := false
	for _, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if m := headingRe.FindStringSubmatch(ln); m != nil {
			l := len(m[1])
			if l == 1 {
				continue
			}
			if level == 0 || l < level {
				level = l
			}
		}
	}
	if level == 0 {
		return out, report
	}

	type block struct {
		key   string
		lines []string
	}
	var blocks []block
	cur := block{}
	inFence = false
	for _, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inFence = !inFence
		} else if !inFence {
			if m := headingRe.FindStringSubmatch(ln); m != nil && len(m[1]) == level {
				blocks = append(blocks, cur)
				cur = block{key: classifyHeading(m[2])}
				if cur.key == "" {
					cur.lines = append(cur.lines, ln)
				}
				continue
			}
		}
		cur.lines = append(cur.lines, ln)
	}
	blocks = append(blocks, cur)

	var rest []string
	for _, bl := range blocks {
		body := strings.TrimSpace(strings.Join(bl.lines, "\n"))
		if bl.key != "" && out[bl.key] == "" && body != "" {
			out[bl.key] = body
			continue
		}
		if body != "" {
			rest = append(rest, body)
		}
	}
	return out, strings.TrimSpace(strings.Join(rest, "\n\n"))
}

// --- CWE guess ---

var cweTable = []struct {
	words []string
	cwe   string
}{
	{[]string{"sqli", "sql injection", "sql 注入", "sql 인젝션"}, "CWE-89: SQL Injection"},
	{[]string{"nosql"}, "CWE-943: Improper Neutralization of Special Elements in Data Query Logic"},
	{[]string{"stored xss", "reflected xss", "dom xss", "xss", "cross-site scripting", "cross site scripting"}, "CWE-79: Cross-site Scripting"},
	{[]string{"csrf", "cross-site request forgery"}, "CWE-352: Cross-Site Request Forgery"},
	{[]string{"ssrf", "server-side request forgery"}, "CWE-918: Server-Side Request Forgery"},
	{[]string{"xxe", "xml external entit"}, "CWE-611: Improper Restriction of XML External Entity Reference"},
	{[]string{"ssti", "template injection"}, "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine"},
	{[]string{"command injection", "os command", "rce", "remote code execution", "code execution"}, "CWE-78: OS Command Injection"},
	{[]string{"code injection"}, "CWE-94: Code Injection"},
	{[]string{"lfi", "path traversal", "directory traversal", "file inclusion"}, "CWE-22: Path Traversal"},
	{[]string{"file upload", "unrestricted upload"}, "CWE-434: Unrestricted Upload of File with Dangerous Type"},
	{[]string{"idor", "insecure direct object", "bola", "broken object level"}, "CWE-639: Authorization Bypass Through User-Controlled Key"},
	{[]string{"broken access control", "access control", "authorization bypass", "privilege escalation", "missing authorization"}, "CWE-285: Improper Authorization"},
	{[]string{"authentication bypass", "auth bypass", "broken authentication"}, "CWE-287: Improper Authentication"},
	{[]string{"open redirect"}, "CWE-601: Open Redirect"},
	{[]string{"deserialization"}, "CWE-502: Deserialization of Untrusted Data"},
	{[]string{"information disclosure", "info disclosure", "sensitive data exposure", "information leak", "leak"}, "CWE-200: Exposure of Sensitive Information"},
	{[]string{"hardcoded", "hard-coded", "exposed secret", "api key"}, "CWE-798: Use of Hard-coded Credentials"},
	{[]string{"weak password", "default credential", "default password"}, "CWE-1392: Use of Default Credentials"},
	{[]string{"cors"}, "CWE-942: Permissive Cross-domain Policy"},
	{[]string{"clickjacking"}, "CWE-1021: Improper Restriction of Rendered UI Layers"},
	{[]string{"jwt"}, "CWE-347: Improper Verification of Cryptographic Signature"},
	{[]string{"race condition"}, "CWE-362: Race Condition"},
	{[]string{"request smuggling"}, "CWE-444: HTTP Request Smuggling"},
	{[]string{"crlf", "header injection"}, "CWE-93: CRLF Injection"},
	{[]string{"ldap injection"}, "CWE-90: LDAP Injection"},
	{[]string{"prototype pollution"}, "CWE-1321: Prototype Pollution"},
	{[]string{"rate limit", "brute force"}, "CWE-307: Improper Restriction of Excessive Authentication Attempts"},
	{[]string{"subdomain takeover"}, "CWE-350: Reliance on Reverse DNS Resolution"},
	{[]string{"misconfiguration", "misconfig"}, "CWE-16: Configuration"},
}

var cweIDRe = regexp.MustCompile(`(?i)\bCWE-\d+\b`)

func guessCWE(s string) string {
	if id := cweIDRe.FindString(s); id != "" {
		return strings.ToUpper(id)
	}
	low := strings.ToLower(s)
	for _, row := range cweTable {
		for _, w := range row.words {
			if strings.Contains(low, w) {
				return row.cwe
			}
		}
	}
	return ""
}

// --- shared building blocks ---

func todo(what string) string { return "_TODO: " + what + "_" }

func or(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func fenced(s string) string {
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	return fence + "\n" + s + "\n" + fence
}

// stepsBody returns the reproduction steps: the lifted section, or a list
// built from the linked requests and raw evidence.
func (v platformView) stepsBody() string {
	if v.steps != "" {
		return v.steps
	}
	var b strings.Builder
	n := 0
	for _, t := range v.f.TrafficBindings {
		n++
		fmt.Fprintf(&b, "%d. Send `%s %s` (evidence #%d, %s) and observe status %d.\n", n, t.Snapshot.Method, strings.ReplaceAll(t.Snapshot.URL, "`", "%60"), t.ID, nz(t.Role, "request"), t.Snapshot.Status)
		if note := strings.TrimSpace(t.Note); note != "" {
			fmt.Fprintf(&b, "   %s\n", strings.ReplaceAll(note, "\n", "\n   "))
		}
	}
	if v.evidence != "" {
		n++
		fmt.Fprintf(&b, "%d. Reproduce with the captured request/output below:\n\n%s\n", n, indent(fenced(v.evidence), "   "))
	}
	if n == 0 {
		return todo("list the exact steps a triager can follow to reproduce the issue.")
	}
	return strings.TrimRight(b.String(), "\n")
}

func indent(s, pad string) string {
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

// evidenceBody returns raw evidence and linked traffic, for PoC sections.
func (v platformView) evidenceBody() string {
	var parts []string
	if v.evidence != "" && v.steps != "" { // otherwise already shown in steps
		parts = append(parts, fenced(v.evidence))
	}
	if t := strings.TrimSpace(findingTrafficMarkdown(v.f, false, locale.En)); t != "" {
		t = strings.TrimPrefix(t, "## Linked traffic evidence")
		parts = append(parts, "**Linked traffic evidence**\n\n"+strings.TrimSpace(t))
	}
	return strings.Join(parts, "\n\n")
}

func (v platformView) impactBody() string {
	return or(v.impact, todo("describe what an attacker gains (data, accounts, money, availability) and who is affected."))
}

func (v platformView) remediationBody() string {
	return or(v.remediation, todo("describe how to fix the issue."))
}

func (v platformView) summaryBody() string {
	return or(v.summary, todo("one-paragraph summary of the vulnerability."))
}

func writeSection(b *strings.Builder, heading, body string) {
	body = strings.TrimSpace(body)
	if body == "" {
		return
	}
	fmt.Fprintf(b, "%s\n\n%s\n\n", heading, body)
}

// metaTable renders the submission form fields as a two-column table.
func metaTable(rows [][2]string) string {
	var b strings.Builder
	b.WriteString("| Field | Value |\n| --- | --- |\n")
	for _, r := range rows {
		if strings.TrimSpace(r[1]) == "" {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s |\n", r[0], strings.ReplaceAll(strings.ReplaceAll(r[1], "|", "\\|"), "\n", " "))
	}
	return b.String()
}

func (v platformView) weaknessLine() string {
	switch {
	case v.cwe != "" && v.weakness != "" && !strings.Contains(strings.ToLower(v.cwe), strings.ToLower(v.weakness)):
		return v.cwe + " (" + v.weakness + ")"
	case v.cwe != "":
		return v.cwe
	}
	return v.weakness
}

// --- platform renderers ---

// HackerOne's default report template: Summary, Steps To Reproduce,
// Supporting Material/References, Impact. Form fields go above.
func renderHackerOne(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Asset", or(v.asset, todo("select the in-scope asset"))},
		{"Weakness", or(v.weaknessLine(), todo("select a weakness"))},
		{"Severity", v.severity + " (set the CVSS vector in the form)"},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Summary:", v.summaryBody())
	writeSection(&b, "## Steps To Reproduce:", v.stepsBody())
	refs := strings.TrimSpace(strings.Join(nonEmpty(v.evidenceBody(), v.details, v.references), "\n\n"))
	writeSection(&b, "## Supporting Material/References:", or(refs, todo("attach screenshots, videos or request/response logs.")))
	writeSection(&b, "## Impact", v.impactBody())
	writeSection(&b, "## Recommended Fix", v.remediation)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// Bugcrowd submission: Summary title, Target, VRT, URL, then Overview,
// Walkthrough & PoC, Vulnerability evidence, Demonstrated impact.
func renderBugcrowd(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Target", or(v.asset, todo("select the target"))},
		{"VRT category", or(v.weakness, todo("pick the Vulnerability Rating Taxonomy entry"))},
		{"Suggested priority", bugcrowdPriority(v.f.Severity) + " (" + v.severity + ")"},
		{"URL / location", v.endpoint},
		{"CWE", v.cwe},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Overview", v.summaryBody())
	writeSection(&b, "## Walkthrough & PoC", v.stepsBody())
	writeSection(&b, "## Vulnerability Evidence", strings.Join(nonEmpty(v.evidenceBody(), v.details), "\n\n"))
	writeSection(&b, "## Demonstrated Impact", v.impactBody())
	writeSection(&b, "## Recommended Fix", v.remediation)
	writeSection(&b, "## References", v.references)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// Intigriti submission: Domain, Type, Severity, Endpoint, then
// Description, Proof of Concept, Impact, Recommended solution.
func renderIntigriti(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Domain / asset", or(v.asset, todo("select the asset"))},
		{"Type", or(v.weaknessLine(), todo("select the vulnerability type"))},
		{"Severity", v.severity + " (set the CVSS vector in the form)"},
		{"Endpoint / location", v.endpoint},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Description", strings.Join(nonEmpty(v.summaryBody(), v.details), "\n\n"))
	writeSection(&b, "## Proof of Concept", strings.Join(nonEmpty(v.stepsBody(), v.evidenceBody()), "\n\n"))
	writeSection(&b, "## Impact", v.impactBody())
	writeSection(&b, "## Recommended Solution", v.remediation)
	writeSection(&b, "## References", v.references)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// YesWeHack report form: Bug type, Scope, Endpoint, Vulnerable part,
// Payload, Technical environment, then Description, Exploitation, PoC,
// Risk, Remediation.
func renderYesWeHack(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Bug type", or(v.weaknessLine(), todo("select the bug type"))},
		{"Scope", or(v.asset, todo("select the scope"))},
		{"Endpoint", v.endpoint},
		{"Vulnerable part", todo("parameter, header, cookie or body field")},
		{"Payload", todo("the payload that triggers the issue")},
		{"Technical environment", todo("browser / OS / tool versions")},
		{"Severity", v.severity + " (set the CVSS vector in the form)"},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Description", strings.Join(nonEmpty(v.summaryBody(), v.details), "\n\n"))
	writeSection(&b, "## Exploitation", v.stepsBody())
	writeSection(&b, "## PoC", or(v.evidenceBody(), todo("attach screenshots or a video.")))
	writeSection(&b, "## Risk", v.impactBody())
	writeSection(&b, "## Remediation", v.remediationBody())
	writeSection(&b, "## References", v.references)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// Immunefi report: Brief/Intro, Vulnerability Details, Impact Details,
// References, Proof of Concept.
func renderImmunefi(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Target", or(v.asset, todo("asset / contract address"))},
		{"Impact category", todo("select the program's impact category")},
		{"Severity", v.severity},
		{"Weakness", v.weaknessLine()},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Brief/Intro", v.summaryBody())
	writeSection(&b, "## Vulnerability Details", or(v.details, todo("explain the root cause, with code references.")))
	writeSection(&b, "## Impact Details", v.impactBody())
	writeSection(&b, "## References", v.references)
	writeSection(&b, "## Proof of Concept", strings.Join(nonEmpty(v.stepsBody(), v.evidenceBody()), "\n\n"))
	writeSection(&b, "## Recommendation", v.remediation)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// GitHub private vulnerability report / repository security advisory
// template: Summary, Details, PoC, Impact.
func renderGitHub(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Title: %s -->\n", v.title)
	fmt.Fprintf(&b, "<!-- Severity: %s", v.severity)
	if v.cwe != "" {
		fmt.Fprintf(&b, " · Weakness: %s", v.cwe)
	}
	b.WriteString(" -->\n\n")
	writeSection(&b, "### Summary", v.summaryBody())
	writeSection(&b, "### Details", or(v.details, todo("root cause, affected code paths and versions.")))
	writeSection(&b, "### PoC", strings.Join(nonEmpty(v.stepsBody(), v.evidenceBody()), "\n\n"))
	writeSection(&b, "### Impact", v.impactBody())
	writeSection(&b, "### Remediation", v.remediation)
	writeSection(&b, "### References", v.references)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// GitLab confidential security issue, following GitLab's "Vulnerability
// Disclosure" issue template, with quick actions at the end.
func renderGitLab(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Title: %s -->\n\n", v.title)
	writeSection(&b, "### Summary", v.summaryBody())
	writeSection(&b, "### Steps to reproduce", v.stepsBody())
	writeSection(&b, "### Impact", v.impactBody())
	writeSection(&b, "### Examples", strings.Join(nonEmpty(v.endpoint, v.details), "\n\n"))
	writeSection(&b, "### What is the current *bug* behavior?", todo("what happens now."))
	writeSection(&b, "### What is the expected *correct* behavior?", todo("what should happen instead."))
	writeSection(&b, "### Relevant logs and/or screenshots", v.evidenceBody())
	writeSection(&b, "### Possible fixes", v.remediation)
	b.WriteString("/confidential\n/label ~security ~\"type::bug\"\n")
	if sev := gitlabSeverity(v.f.Severity); sev != "" {
		fmt.Fprintf(&b, "/label ~\"severity::%s\"\n", sev)
	}
	return b.String()
}

func gitlabSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "1"
	case "high":
		return "2"
	case "medium":
		return "3"
	case "low":
		return "4"
	}
	return ""
}

// Jira Cloud renders pasted Markdown; the layout mirrors a typical
// security bug ticket: fields, Description, Steps, Expected/Actual,
// Impact, Remediation.
func renderJira(v platformView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", v.title)
	b.WriteString(metaTable([][2]string{
		{"Issue type", "Bug (Security)"},
		{"Priority", jiraPriority(v.f.Severity)},
		{"Labels", strings.Join(nonEmpty("security", labelize(v.weakness)), ", ")},
		{"Component / asset", v.asset},
		{"Weakness", v.weaknessLine()},
	}))
	b.WriteString("\n")
	writeSection(&b, "## Description", strings.Join(nonEmpty(v.summaryBody(), v.details), "\n\n"))
	writeSection(&b, "## Steps to Reproduce", v.stepsBody())
	writeSection(&b, "## Expected Result", todo("what should happen."))
	writeSection(&b, "## Actual Result", or(v.evidenceBody(), todo("what happens.")))
	writeSection(&b, "## Impact", v.impactBody())
	writeSection(&b, "## Remediation", v.remediationBody())
	writeSection(&b, "## References", v.references)
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func jiraPriority(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Highest"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	}
	return "Lowest"
}

var labelRe = regexp.MustCompile(`[^a-z0-9]+`)

func labelize(s string) string {
	return strings.Trim(labelRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

func nonEmpty(xs ...string) []string {
	out := xs[:0:0]
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			out = append(out, strings.TrimSpace(x))
		}
	}
	return out
}

// PlatformStyleIDs returns the accepted style ids, sorted, for errors.
func PlatformStyleIDs() []string {
	ids := make([]string, 0, len(Platforms))
	for _, p := range Platforms {
		ids = append(ids, string(p.ID))
	}
	sort.Strings(ids)
	return ids
}
