// Package bac decides broken-access-control / IDOR from a two-account replay,
// after cain-agent's bac_core: replay the owner's (A) request with another
// account's (B) session and compare. Pure functions, no I/O.
//
// Read (RBAC/IDOR): vulnerable when B gets a 2xx whose body matches A's
// (similarity ≥ threshold, or A's private markers appear), and an anonymous
// request does NOT get the same content (shared/public resources are not BAC).
// Write (MBAC): direct responses are unreliable, so the verdict comes from the
// owner's own page afterwards: insert = new token appears; update = new token
// appears and the old value disappears; delete = the old value disappears.
// A confirmed issue must reproduce on every run (at least two).
package bac

import (
	"strings"
	"unicode"
)

const DefaultThreshold = 0.7

type Response struct {
	Status int    `json:"status"`
	Body   string `json:"-"`
	Length int    `json:"length"`
}

type ReadInput struct {
	Owner     Response   // A's own request
	Attacker  []Response // B's replays (one per run)
	Anonymous *Response  // optional unauthenticated replay
	Markers   []string   // values private to A (email, user id, order no.)
	Threshold float64
}

type Verdict struct {
	Verdict    string   `json:"verdict"` // vulnerable | not_vulnerable | inconclusive
	Reasons    []string `json:"reasons"`
	Similarity float64  `json:"similarity,omitempty"`
	Markers    []string `json:"markers_leaked,omitempty"`
	Runs       int      `json:"runs"`
}

func ok2xx(s int) bool { return s >= 200 && s < 300 }

// JudgeRead evaluates a read-access replay.
func JudgeRead(in ReadInput) Verdict {
	th := in.Threshold
	if th <= 0 || th > 1 {
		th = DefaultThreshold
	}
	v := Verdict{Runs: len(in.Attacker), Reasons: []string{}}
	if !ok2xx(in.Owner.Status) || strings.TrimSpace(in.Owner.Body) == "" {
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "owner request did not return a 2xx body; fix the baseline request/session first")
		return v
	}
	if len(in.Attacker) < 2 {
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "need at least two attacker replays to confirm")
		return v
	}
	if in.Anonymous != nil && ok2xx(in.Anonymous.Status) && Similarity(in.Owner.Body, in.Anonymous.Body) >= th {
		v.Verdict = "not_vulnerable"
		v.Reasons = append(v.Reasons, "anonymous request gets the same content: the resource is public/shared, not an access-control bug")
		return v
	}
	hits := 0
	minSim := 1.0
	leaked := map[string]bool{}
	for _, r := range in.Attacker {
		sim := Similarity(in.Owner.Body, r.Body)
		if sim < minSim {
			minSim = sim
		}
		got := false
		for _, m := range in.Markers {
			if m = strings.TrimSpace(m); len(m) >= 3 && strings.Contains(r.Body, m) {
				leaked[m] = true
				got = true
			}
		}
		if ok2xx(r.Status) && (sim >= th || got) {
			hits++
		}
	}
	v.Similarity = round(minSim)
	for m := range leaked {
		v.Markers = append(v.Markers, m)
	}
	switch {
	case hits == len(in.Attacker):
		v.Verdict = "vulnerable"
		v.Reasons = append(v.Reasons, "attacker session read the owner's data on every run")
		if len(in.Markers) == 0 {
			v.Reasons = append(v.Reasons, "no owner markers given: verify manually that the returned object belongs to the owner")
		}
	case hits == 0:
		v.Verdict = "not_vulnerable"
		v.Reasons = append(v.Reasons, "attacker session was denied or got different content")
	default:
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "result did not reproduce on every run")
	}
	return v
}

type WriteInput struct {
	Expect   string   // insert | update | delete
	Token    string   // new value written by the attacker (insert/update)
	OldValue string   // value expected to change/disappear (update/delete)
	Before   string   // owner's verification page before the attacker's action
	After    []string // owner's verification page after each attacker action
}

// JudgeWrite evaluates an unauthorised write from the owner's page.
func JudgeWrite(in WriteInput) Verdict {
	v := Verdict{Runs: len(in.After), Reasons: []string{}}
	switch in.Expect {
	case "insert", "update":
		if len(in.Token) < 4 {
			v.Verdict = "inconclusive"
			v.Reasons = append(v.Reasons, "token must be a unique value of at least 4 characters")
			return v
		}
		if strings.Contains(in.Before, in.Token) {
			v.Verdict = "inconclusive"
			v.Reasons = append(v.Reasons, "token is already on the owner's page before the action; use a fresh unique token")
			return v
		}
	case "delete":
		if in.OldValue == "" || !strings.Contains(in.Before, in.OldValue) {
			v.Verdict = "inconclusive"
			v.Reasons = append(v.Reasons, "old_value must be visible on the owner's page before the action")
			return v
		}
	default:
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "expect must be insert, update or delete")
		return v
	}
	if in.Expect == "update" && (in.OldValue == "" || !strings.Contains(in.Before, in.OldValue)) {
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "old_value must be visible on the owner's page before an update")
		return v
	}
	hits := 0
	for _, after := range in.After {
		var ok bool
		switch in.Expect {
		case "insert":
			ok = strings.Contains(after, in.Token)
		case "update":
			ok = strings.Contains(after, in.Token) && !strings.Contains(after, in.OldValue)
		case "delete":
			ok = !strings.Contains(after, in.OldValue)
		}
		if ok {
			hits++
		}
	}
	switch {
	case len(in.After) == 0:
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "no verification after the action")
	case hits == len(in.After):
		v.Verdict = "vulnerable"
		v.Reasons = append(v.Reasons, "the owner's page shows the attacker's "+in.Expect+" on every run")
		if in.Expect == "delete" && len(in.After) < 2 {
			v.Reasons = append(v.Reasons, "delete ran once (destructive): re-create the record and repeat to confirm")
		}
	case hits == 0:
		v.Verdict = "not_vulnerable"
		v.Reasons = append(v.Reasons, "the owner's page did not change")
	default:
		v.Verdict = "inconclusive"
		v.Reasons = append(v.Reasons, "result did not reproduce on every run")
	}
	return v
}

// Similarity is the Jaccard index of the two bodies' word sets (0..1).
func Similarity(a, b string) float64 {
	sa, sb := words(a), words(b)
	if len(sa) == 0 && len(sb) == 0 {
		return 1
	}
	inter := 0
	for w := range sa {
		if sb[w] {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		out[w] = true
	}
	return out
}

func round(f float64) float64 { return float64(int(f*1000+0.5)) / 1000 }
