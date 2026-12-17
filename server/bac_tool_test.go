package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCompareAccessTool(t *testing.T) {
	var mu sync.Mutex
	notes := []string{"alice-note"}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/api/orders/1": // IDOR: any logged-in user reads Alice's order
			if user == "" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"owner":"alice@corp.test","total":99}`))
		case "/api/profile/1": // correct: only Alice
			if user != "u=alice" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"email":"alice@corp.test"}`))
		case "/api/notes/1":
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodPost && user != "" { // unauthorised write
				notes = append(notes, r.FormValue("text"))
				return
			}
			_, _ = w.Write([]byte(strings.Join(notes, ",")))
		}
	}))
	defer site.Close()
	s := &Server{m: &Manager{dir: t.TempDir()}, ctx: context.Background()}
	tool := s.compareAccessTool()
	run := func(in map[string]any) string {
		b, _ := json.Marshal(in)
		res, err := tool.Call(context.Background(), b, nil)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(res)
		return string(out)
	}
	sess := func(u string) map[string]string { return map[string]string{"Cookie": "u=" + u} }
	if out := run(map[string]any{"mode": "read", "request": map[string]any{"url": site.URL + "/api/orders/1"}, "owner_session": sess("alice"), "attacker_session": sess("bob"), "owner_markers": []string{"alice@corp.test"}}); !strings.Contains(out, `\"verdict\":\"vulnerable\"`) {
		t.Fatalf("IDOR not detected: %s", out)
	}
	if out := run(map[string]any{"mode": "read", "request": map[string]any{"url": site.URL + "/api/profile/1"}, "owner_session": sess("alice"), "attacker_session": sess("bob")}); !strings.Contains(out, `\"verdict\":\"not_vulnerable\"`) {
		t.Fatalf("false positive: %s", out)
	}
	if out := run(map[string]any{"mode": "write", "expect": "insert", "token": "bob-was-here-1",
		"action":           map[string]any{"method": "POST", "url": site.URL + "/api/notes/1", "headers": map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "body": "text=bob-was-here-1"},
		"verify":           map[string]any{"url": site.URL + "/api/notes/1"},
		"owner_session":    sess("alice"), "attacker_session": sess("bob")}); !strings.Contains(out, `\"verdict\":\"vulnerable\"`) {
		t.Fatalf("write BAC not detected: %s", out)
	}
}
