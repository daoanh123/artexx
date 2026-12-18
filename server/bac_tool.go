package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/cskwork/scopeweaver/bac"
	"github.com/cskwork/scopeweaver/redact"
)

type bacRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type bacCall struct {
	Role    string `json:"role"`
	Status  int    `json:"status"`
	Length  int    `json:"length"`
	Snippet string `json:"snippet,omitempty"`
	Error   string `json:"error,omitempty"`
}

var authHeaderNames = []string{"cookie", "authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}

// bacClient sends through the same egress as the agents' own tools (the
// recording proxy when capture is on), so the replays land in Traffic.
func (s *Server) bacClient() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // pentest targets often use self-signed certs
	if p := s.m.ProxyAddr(); p != "" {
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		if u, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *Server) bacSend(ctx context.Context, c *http.Client, r bacRequest, session map[string]string, anonymous bool, role string) (bac.Response, bacCall) {
	call := bacCall{Role: role}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, strings.NewReader(r.Body))
	if err != nil {
		call.Error = err.Error()
		return bac.Response{}, call
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	if anonymous {
		for _, h := range authHeaderNames {
			req.Header.Del(h)
		}
	} else {
		for k, v := range session {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		call.Error = err.Error()
		return bac.Response{}, call
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	call.Status, call.Length = resp.StatusCode, len(body)
	call.Snippet = redact.Text(truncateRunes(strings.TrimSpace(string(body)), 300))
	return bac.Response{Status: resp.StatusCode, Body: string(body), Length: len(body)}, call
}

func validBACURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func (s *Server) compareAccessTool() actool.CoreTool {
	reqSchema := func(desc string) map[string]any {
		return map[string]any{"type": "object", "description": desc, "properties": map[string]any{
			"method":  map[string]any{"type": "string"},
			"url":     map[string]any{"type": "string"},
			"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":    map[string]any{"type": "string"},
		}, "required": []string{"url"}}
	}
	sessSchema := func(desc string) map[string]any {
		return map[string]any{"type": "object", "description": desc, "additionalProperties": map[string]any{"type": "string"}}
	}
	return wrTool("compare_access",
		"Code-judged IDOR / broken access control check with two accounts you control on an in-scope target (method from cain-agent). "+
			"mode=read: sends request with the owner's session (A), then replays it with the attacker's session (B) `runs` times and once with no auth; vulnerable only if B gets the owner's data on every run (body similarity ≥ threshold or owner markers leak) and the anonymous request does not (public resources are not BAC). "+
			"mode=write: sends action with B's session, then loads verify (the owner's page) with A's session; insert/update need a fresh unique token, update/delete need old_value visible before. Never use delete on data you do not own or cannot recreate. "+
			"Returns verdict (vulnerable | not_vulnerable | inconclusive), reasons and per-request status. Report only 'vulnerable' results with report_finding, attaching this output as evidence.",
		objSchema(map[string]any{
			"mode":             map[string]any{"type": "string", "enum": []string{"read", "write"}},
			"request":          reqSchema("mode=read: the owner's request for the object (e.g. GET /api/orders/123)"),
			"action":           reqSchema("mode=write: the state-changing request B attempts on A's object"),
			"verify":           reqSchema("mode=write: a request with which A sees the object (owner's page)"),
			"owner_session":    sessSchema("Headers that authenticate account A (e.g. {\"Cookie\": \"...\"} or {\"Authorization\": \"Bearer ...\"})"),
			"attacker_session": sessSchema("Headers that authenticate account B"),
			"owner_markers":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "mode=read: values private to A (email, user id, order number) that must not appear for B"},
			"expect":           map[string]any{"type": "string", "enum": []string{"insert", "update", "delete"}},
			"token":            strParam("mode=write: fresh unique value written by B (insert/update)"),
			"old_value":        strParam("mode=write: value on A's page that update/delete should change"),
			"runs":             map[string]any{"type": "integer", "description": "Replays per check, default 2, max 5"},
			"threshold":        map[string]any{"type": "number", "description": "Body similarity threshold, default 0.7"},
			"check_anonymous":  map[string]any{"type": "boolean", "description": "mode=read: also replay without auth headers (default true)"},
		}, "mode", "owner_session", "attacker_session"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Mode            string            `json:"mode"`
				Request         bacRequest        `json:"request"`
				Action          bacRequest        `json:"action"`
				Verify          bacRequest        `json:"verify"`
				OwnerSession    map[string]string `json:"owner_session"`
				AttackerSession map[string]string `json:"attacker_session"`
				Markers         []string          `json:"owner_markers"`
				Expect          string            `json:"expect"`
				Token           string            `json:"token"`
				OldValue        string            `json:"old_value"`
				Runs            int               `json:"runs"`
				Threshold       float64           `json:"threshold"`
				CheckAnonymous  *bool             `json:"check_anonymous"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			if len(a.OwnerSession) == 0 || len(a.AttackerSession) == 0 {
				return actool.Errorf("owner_session and attacker_session are both required (two different accounts)"), nil
			}
			if a.Runs <= 0 {
				a.Runs = 2
			}
			if a.Runs > 5 {
				a.Runs = 5
			}
			c := s.bacClient()
			var calls []bacCall
			var verdict bac.Verdict
			switch a.Mode {
			case "read":
				if !validBACURL(a.Request.URL) {
					return actool.Errorf("request.url must be an http(s) URL"), nil
				}
				owner, call := s.bacSend(ctx, c, a.Request, a.OwnerSession, false, "owner")
				calls = append(calls, call)
				ri := bac.ReadInput{Owner: owner, Markers: a.Markers, Threshold: a.Threshold}
				for i := 0; i < a.Runs; i++ {
					r, call := s.bacSend(ctx, c, a.Request, a.AttackerSession, false, fmt.Sprintf("attacker#%d", i+1))
					calls = append(calls, call)
					ri.Attacker = append(ri.Attacker, r)
				}
				if a.CheckAnonymous == nil || *a.CheckAnonymous {
					r, call := s.bacSend(ctx, c, a.Request, nil, true, "anonymous")
					calls = append(calls, call)
					ri.Anonymous = &r
				}
				verdict = bac.JudgeRead(ri)
			case "write":
				if !validBACURL(a.Action.URL) || !validBACURL(a.Verify.URL) {
					return actool.Errorf("action.url and verify.url must be http(s) URLs"), nil
				}
				if a.Expect == "delete" {
					a.Runs = 1 // destructive: confirm by recreating and calling again
				}
				before, call := s.bacSend(ctx, c, a.Verify, a.OwnerSession, false, "owner-before")
				calls = append(calls, call)
				wi := bac.WriteInput{Expect: a.Expect, Token: a.Token, OldValue: a.OldValue, Before: before.Body}
				if pre := bac.JudgeWrite(bac.WriteInput{Expect: a.Expect, Token: a.Token, OldValue: a.OldValue, Before: before.Body, After: []string{before.Body}}); pre.Verdict == "inconclusive" {
					verdict = pre // precondition failed: do not send the write
					break
				}
				for i := 0; i < a.Runs; i++ {
					_, call := s.bacSend(ctx, c, a.Action, a.AttackerSession, false, fmt.Sprintf("attacker-action#%d", i+1))
					calls = append(calls, call)
					after, call := s.bacSend(ctx, c, a.Verify, a.OwnerSession, false, fmt.Sprintf("owner-after#%d", i+1))
					calls = append(calls, call)
					wi.After = append(wi.After, after.Body)
				}
				verdict = bac.JudgeWrite(wi)
			default:
				return actool.Errorf("mode must be read or write"), nil
			}
			return jsonResult(map[string]any{"verdict": verdict.Verdict, "detail": verdict, "requests": calls})
		})
}
