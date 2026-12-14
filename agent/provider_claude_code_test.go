package agent

import (
	"testing"

	"github.com/cskwork/scopeweaver/claudecode"
)

// Claude Code profiles keep no credential, endpoint, or proxy and are ready
// without a key: the signed-in CLI owns authentication.
func TestClaudeCodeConfigNeedsNoKey(t *testing.T) {
	c := ConfigFrom(claudecode.Format, "", "https://example.invalid", "sk-ignored", "http://proxy.invalid")
	if c.Provider() != claudecode.Format || c.Model != claudecode.DefaultModel {
		t.Fatalf("provider %q model %q", c.Provider(), c.Model)
	}
	if c.APIKey != "" || c.BaseURL != "" || c.Proxy != "" {
		t.Fatalf("credential fields retained: %+v", c)
	}
	if !c.Ready() {
		t.Fatal("claude-code config should be ready without a key")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatal(err)
	}
}
