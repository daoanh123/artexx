// Task skill set messages: category skill presets and the create-task skill picker.
// English is the source catalog; Korean must define every key.

export const en = {
  label: "Skills",
  presetLabel: "Category skill set",
  presetHelp:
    "New tasks in this category start with these skills. Workers get them on top of their own skills. Tasks already created keep their own set.",
  taskHelp:
    "Filled from the category's skill set; you can change it. Workers of this task get these skills on top of their own. Leave empty to use only the agent defaults.",
  search: "Search skills",
  empty: "No skills match",
  selected: "{count} selected",
  selectMatching: "Select matching ({count})",
  clear: "Clear",
  appliedFromCategory: "Applied {count} skills from category {name}",
};

export const ko: Record<keyof typeof en, string> = {
  label: "스킬",
  presetLabel: "분류 스킬 세트",
  presetHelp:
    "이 분류의 새 작업은 이 스킬로 시작합니다. 워커는 자신의 스킬에 더해 이 스킬을 받습니다. 이미 만든 작업은 기존 세트를 유지합니다.",
  taskHelp:
    "분류의 스킬 세트로 채워지며 변경할 수 있습니다. 이 작업의 워커는 자신의 스킬에 더해 이 스킬을 받습니다. 비워 두면 에이전트 기본 스킬만 사용합니다.",
  search: "스킬 검색",
  empty: "일치하는 스킬이 없습니다",
  selected: "{count}개 선택됨",
  selectMatching: "일치 항목 선택 ({count})",
  clear: "지우기",
  appliedFromCategory: "분류 {name}의 스킬 {count}개를 적용했습니다",
};
