package locale

// 0-day hunt API messages (server/zeroday.go).
func init() {
	RegisterAll(map[string]map[Lang]string{
		"Choose a source: a GitHub repository or an uploaded file":                     {En: "Choose a source: a GitHub repository or an uploaded file", Ko: "소스를 선택하세요: GitHub 저장소 또는 업로드한 파일", ZhHans: "请选择来源：GitHub 仓库或上传的文件"},
		"Repository must be a GitHub repository such as https://github.com/owner/repo": {En: "Repository must be a GitHub repository such as https://github.com/owner/repo", Ko: "저장소는 https://github.com/owner/repo 형식의 GitHub 저장소여야 합니다", ZhHans: "仓库必须是 GitHub 仓库，例如 https://github.com/owner/repo"},
		"Invalid branch or tag":        {En: "Invalid branch or tag", Ko: "유효하지 않은 브랜치 또는 태그입니다", ZhHans: "分支或标签无效"},
		"Invalid report platform: %s":  {En: "Invalid report platform: %s", Ko: "유효하지 않은 보고서 플랫폼: %s", ZhHans: "报告平台无效：%s"},
		"0-day hunt not found":         {En: "0-day hunt not found", Ko: "0-day 헌트를 찾을 수 없습니다", ZhHans: "未找到 0-day 狩猎"},
		"The server is shutting down":  {En: "The server is shutting down", Ko: "서버가 종료되는 중입니다", ZhHans: "服务器正在关闭"},
		"Invalid LLM profile list: %s": {En: "Invalid LLM profile list: %s", Ko: "유효하지 않은 LLM 프로필 목록: %s", ZhHans: "LLM 配置列表无效：%s"},
	})
}
