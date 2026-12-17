// Package cloudaudit holds deterministic, read-only cloud posture checks
// ported from cdxiaodong/cain-agent (Apache-2.0): IAM/RAM/CAM privilege
// escalation graphs, Kubernetes RBAC analysis, Terraform static checks and
// anonymous storage-bucket exposure probes.
//
// Severity always comes from the rule tables in this package, never from a
// model. Analyzers only read the input they are given; the storage probe is
// the only code that touches the network and it sends anonymous GETs to known
// cloud storage hosts only.
package cloudaudit

import (
	"sort"
	"strings"
)

// Analyzer kinds accepted by Analyze.
const (
	KindIAM       = "iam"
	KindK8s       = "k8s"
	KindTerraform = "terraform"
	KindStorage   = "storage"
)

// Severity levels, highest first.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

var sevRank = map[string]int{SevInfo: 0, SevLow: 1, SevMedium: 2, SevHigh: 3, SevCritical: 4}

// SeverityRank orders severities; unknown values rank lowest.
func SeverityRank(s string) int { return sevRank[s] }

// Finding is one rule hit.
type Finding struct {
	RuleID   string         `json:"rule_id"`
	Severity string         `json:"severity"`
	Resource string         `json:"resource"`
	Title    string         `json:"title"`
	Detail   string         `json:"detail,omitempty"`
	Evidence map[string]any `json:"evidence,omitempty"`
}

// Result is what every analyzer returns.
type Result struct {
	Kind     string         `json:"kind"`
	Provider string         `json:"provider,omitempty"`
	Findings []Finding      `json:"findings"`
	Graph    *Graph         `json:"graph,omitempty"`
	Paths    [][]string     `json:"paths,omitempty"`
	Summary  map[string]int `json:"summary"`
	Warnings []string       `json:"warnings,omitempty"`
}

func (r *Result) finish() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if SeverityRank(a.Severity) != SeverityRank(b.Severity) {
			return SeverityRank(a.Severity) > SeverityRank(b.Severity)
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.RuleID < b.RuleID
	})
	r.Summary = map[string]int{SevCritical: 0, SevHigh: 0, SevMedium: 0, SevLow: 0, SevInfo: 0}
	for _, f := range r.Findings {
		r.Summary[f.Severity]++
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Graph != nil {
		r.Paths = r.Graph.PathsToPrivilege()
	}
}

func maxSeverity(a, b string) string {
	if SeverityRank(b) > SeverityRank(a) {
		return b
	}
	return a
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
