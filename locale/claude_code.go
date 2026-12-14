package locale

func init() {
	RegisterAll(map[string]map[Lang]string{
		"local_llm_only: Claude Code subscription inference runs in Anthropic's cloud":                                               {En: "local_llm_only: Claude Code subscription inference runs in Anthropic's cloud", Ko: "local_llm_only: Claude Code 구독 추론은 Anthropic 클라우드에서 실행됩니다", ZhHans: "local_llm_only：Claude Code 订阅推理在 Anthropic 云端运行"},
		"Claude Code CLI was not found (%s). Install Claude Code on the ScopeWeaver server and sign in with your Claude account.":    {En: "Claude Code CLI was not found (%s). Install Claude Code on the ScopeWeaver server and sign in with your Claude account.", Ko: "Claude Code CLI를 찾을 수 없습니다(%s). ScopeWeaver 서버에 Claude Code를 설치하고 Claude 계정으로 로그인하세요.", ZhHans: "未找到 Claude Code CLI（%s）。请在 ScopeWeaver 服务器上安装 Claude Code 并使用 Claude 账号登录。"},
		"Claude Code is not signed in to a Claude account on the ScopeWeaver server. Run claude there and sign in with /login. (%s)": {En: "Claude Code is not signed in to a Claude account on the ScopeWeaver server. Run claude there and sign in with /login. (%s)", Ko: "ScopeWeaver 서버의 Claude Code가 Claude 계정에 로그인되어 있지 않습니다. 서버에서 claude를 실행하고 /login으로 로그인하세요. (%s)", ZhHans: "ScopeWeaver 服务器上的 Claude Code 尚未登录 Claude 账号。请在服务器上运行 claude 并使用 /login 登录。（%s）"},
	})
}
