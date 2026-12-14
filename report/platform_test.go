package report

import (
	"strings"
	"testing"
	"time"

	"github.com/cskwork/scopeweaver/db"
)

func platformFixture() *db.DBFinding {
	f := &db.DBFinding{
		ID: 7, Name: "SQL injection in login", VulnClass: "SQLi", Severity: "high", Status: "confirmed",
		Summary:  "The username parameter is concatenated into a SQL query.",
		Evidence: "POST /login username=' OR 1=1--",
		Report: "# Report\n\n## Details\n\nRoot cause text.\n\n```\n## Remediation inside fence\n```\n\n" +
			"## Impact\n\nFull database read.\n\n## Remediation\n\nUse prepared statements.\n",
		CreatedAt: time.Unix(0, 0),
	}
	f.TrafficBindings = []db.FindingTrafficBinding{{ID: 3, Role: "exploit"}}
	f.TrafficBindings[0].Snapshot.Method = "POST"
	f.TrafficBindings[0].Snapshot.URL = "https://app.example.com/login?x=1"
	f.TrafficBindings[0].Snapshot.Status = 200
	return f
}

func TestPlatformStylesRenderExpectedSections(t *testing.T) {
	want := map[PlatformStyle][]string{
		StyleHackerOne: {"## Summary:", "## Steps To Reproduce:", "## Supporting Material/References:", "## Impact"},
		StyleBugcrowd:  {"## Overview", "## Walkthrough & PoC", "## Vulnerability Evidence", "## Demonstrated Impact", "P2"},
		StyleIntigriti: {"## Description", "## Proof of Concept", "## Impact", "## Recommended Solution"},
		StyleYesWeHack: {"Bug type", "## Exploitation", "## PoC", "## Risk", "## Remediation"},
		StyleImmunefi:  {"## Brief/Intro", "## Vulnerability Details", "## Impact Details", "## Proof of Concept"},
		StyleGitHub:    {"### Summary", "### Details", "### PoC", "### Impact"},
		StyleGitLab:    {"### Steps to reproduce", "/confidential", "severity::2"},
		StyleJira:      {"## Steps to Reproduce", "## Expected Result", "| Priority | High |"},
	}
	f := platformFixture()
	for _, p := range Platforms {
		out := PlatformFindingMarkdown(p.ID, f, time.Unix(0, 0))
		for _, s := range append(want[p.ID], "Full database read.", f.Summary) {
			if !strings.Contains(out, s) {
				t.Errorf("%s: missing %q in:\n%s", p.ID, s, out)
			}
		}
		if strings.Contains(out, "%!") {
			t.Errorf("%s: bad interpolation", p.ID)
		}
	}
}

func TestPlatformViewLiftsSectionsAndGuessesCWE(t *testing.T) {
	v := newPlatformView(platformFixture())
	if v.cwe != "CWE-89: SQL Injection" {
		t.Fatalf("cwe = %q", v.cwe)
	}
	if v.asset != "app.example.com" || v.endpoint != "POST https://app.example.com/login?x=1" {
		t.Fatalf("asset/endpoint = %q / %q", v.asset, v.endpoint)
	}
	if v.impact != "Full database read." || v.remediation != "Use prepared statements." {
		t.Fatalf("lifted impact/remediation = %q / %q", v.impact, v.remediation)
	}
	if !strings.Contains(v.details, "Root cause text.") || !strings.Contains(v.details, "Remediation inside fence") || strings.Contains(v.details, "Full database read.") {
		t.Fatalf("details = %q", v.details)
	}
}

func TestPlatformPlaceholdersWhenReportIsEmpty(t *testing.T) {
	f := &db.DBFinding{ID: 1, Severity: "low"}
	out := PlatformFindingMarkdown(StyleHackerOne, f, time.Unix(0, 0))
	if !strings.Contains(out, "_TODO: describe what an attacker gains") || !strings.Contains(out, "_TODO: list the exact steps") {
		t.Fatalf("missing placeholders:\n%s", out)
	}
}

func TestParsePlatformStyle(t *testing.T) {
	for in, want := range map[string]PlatformStyle{"": StyleDefault, "default": StyleDefault, "HackerOne": StyleHackerOne, " gitlab ": StyleGitLab} {
		if got, ok := ParsePlatformStyle(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	if _, ok := ParsePlatformStyle("nope"); ok {
		t.Error("unknown style accepted")
	}
}

func TestPlatformFindingsMarkdownSortsAndSeparates(t *testing.T) {
	low := &db.DBFinding{ID: 1, Name: "Low one", Severity: "low"}
	crit := &db.DBFinding{ID: 2, Name: "Critical one", Severity: "critical"}
	out := PlatformFindingsMarkdown(StyleGitHub, []*db.DBFinding{low, crit}, time.Unix(0, 0))
	if strings.Index(out, "Critical one") > strings.Index(out, "Low one") || !strings.Contains(out, "\n---\n") {
		t.Fatalf("unexpected order or separator:\n%s", out)
	}
}

func TestNestHeadings(t *testing.T) {
	got := nestHeadings("# Title\n\n## A\n\n```\n# keep\n```\n\n### B", 4)
	want := "#### A\n\n```\n# keep\n```\n\n##### B"
	if got != want {
		t.Fatalf("got %q", got)
	}
}
