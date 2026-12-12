package agent

import (
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// hiddenEnvKeys are ScopeWeaver's own credentials. Commands the model writes
// (Bash, background tasks, PTY shells) run as the server's user, so a prompt
// injected by a scanned target could otherwise print them with `env`.
var hiddenEnvKeys = map[string]bool{
	"SCOPEWEAVER_PG_DSN":         true,
	"ARTEX_PG_DSN":               true,
	"POSTGRES_PASSWORD":          true,
	"SCOPEWEAVER_LLM_API_KEY":    true,
	"ARTEX_LLM_API_KEY":          true,
	"SCOPEWEAVER_OPENCODE_TOKEN": true,
	"ANTHROPIC_API_KEY":          true,
	"ANTHROPIC_AUTH_TOKEN":       true,
	"OPENAI_API_KEY":             true,
	"OLLAMA_API_KEY":             true,
	"OPENCODE_API_KEY":           true,
	// Claude subscription credentials used by the claude-code provider.
	"CLAUDE_CODE_OAUTH_TOKEN": true,
	"CLAUDE_CONFIG_DIR":       true,
}

// hideFromAgentShell reports whether an inherited variable must not reach a
// model-authored command.
func hideFromAgentShell(key string) bool {
	return hiddenEnvKeys[strings.ToUpper(key)]
}

func init() {
	actool.EnvFilter = hideFromAgentShell
}
