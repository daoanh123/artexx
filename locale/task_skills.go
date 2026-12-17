package locale

// Category skill preset / task skill set messages (db/task_skills.go, server/task_categories.go).
func init() {
	RegisterAll(map[string]map[Lang]string{
		"invalid task skill set":                                  {En: "invalid task skill set", Ko: "유효하지 않은 작업 스킬 세트", ZhHans: "任务技能集无效"},
		"Invalid skill set: use skill folder names, at most 1000": {En: "Invalid skill set: use skill folder names, at most 1000", Ko: "유효하지 않은 스킬 세트: 스킬 폴더 이름을 사용하고 최대 1000개까지 선택하세요", ZhHans: "技能集无效：请使用技能文件夹名称，最多 1000 个"},
	})
}
