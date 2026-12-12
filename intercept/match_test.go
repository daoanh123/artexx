package intercept

import (
	"regexp"
	"testing"

	"github.com/cskwork/scopeweaver/db"
)

func testInterceptor(rules ...db.InterceptRule) *Interceptor {
	i := &Interceptor{pending: newPendingManager()}
	for _, r := range rules {
		i.cached = append(i.cached, compiledRule{InterceptRule: r, re: regexp.MustCompile(r.Pattern)})
	}
	return i
}

func rule(id int64, name, action string, priority int, pattern string) db.InterceptRule {
	return db.InterceptRule{ID: id, Name: name, Enabled: true, Priority: priority,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern, Action: action,
		Message: name + " is prohibited"}
}

// A built-in rule left at allow must not hide a lower-priority user deny rule.
func TestBuiltinAllowDoesNotShadowUserRule(t *testing.T) {
	i := testInterceptor(
		rule(1, "[Built-in] Recursive delete", "allow", 100, `rm -rf`),
		rule(2, "my deny", "deny", 10, `rm -rf /data`),
	)
	d, ok := i.Match("bash", []byte(`{"command":"rm -rf /data"}`))
	if !ok || d.Action != "deny" || d.RuleID != 2 || d.DefaultAllow {
		t.Fatalf("got %+v ok=%v, want user deny rule 2", d, ok)
	}
}

// When only a built-in allow matches, the decision is flagged so the guard still
// consults the fallback judge, and the "prohibited" seed text is not logged.
func TestBuiltinAllowAloneIsDefaultAllow(t *testing.T) {
	i := testInterceptor(rule(1, "[Built-in] Recursive delete", "allow", 100, `rm -rf`))
	d, ok := i.Match("bash", []byte(`{"command":"rm -rf /tmp/x"}`))
	if !ok || d.Action != "allow" || !d.DefaultAllow {
		t.Fatalf("got %+v ok=%v, want DefaultAllow", d, ok)
	}
	if d.Message != "" {
		t.Fatalf("default allow logged message %q", d.Message)
	}
}

// A user's own allow rule keeps its whitelist meaning.
func TestUserAllowStillWins(t *testing.T) {
	i := testInterceptor(
		rule(1, "trusted cleanup", "allow", 100, `rm -rf`),
		rule(2, "my deny", "deny", 10, `rm -rf`),
	)
	d, ok := i.Match("bash", []byte(`{"command":"rm -rf /tmp/x"}`))
	if !ok || d.Action != "allow" || d.DefaultAllow || d.RuleID != 1 {
		t.Fatalf("got %+v ok=%v, want explicit user allow", d, ok)
	}
}
