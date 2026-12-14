package agent

import "testing"

func TestAgentShellHidesServerCredentials(t *testing.T) {
	for _, k := range []string{"SCOPEWEAVER_PG_DSN", "CLAUDE_CODE_OAUTH_TOKEN", "anthropic_api_key"} {
		if !hideFromAgentShell(k) {
			t.Errorf("%s reaches the agent shell", k)
		}
	}
	for _, k := range []string{"PATH", "HOME", "HTTP_PROXY"} {
		if hideFromAgentShell(k) {
			t.Errorf("%s was hidden", k)
		}
	}
}
