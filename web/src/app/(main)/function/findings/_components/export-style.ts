import type { Locale } from "@/i18n/config";

// Platform layouts for Markdown finding exports (see report/platform.go).
export const FINDING_EXPORT_STYLES = [
  { id: "hackerone", name: "HackerOne" },
  { id: "bugcrowd", name: "Bugcrowd" },
  { id: "intigriti", name: "Intigriti" },
  { id: "yeswehack", name: "YesWeHack" },
  { id: "immunefi", name: "Immunefi" },
  { id: "github", name: "GitHub Security Advisory" },
  { id: "gitlab", name: "GitLab issue" },
  { id: "jira", name: "Jira (Markdown)" },
] as const;

export type FindingExportStyle = "default" | (typeof FINDING_EXPORT_STYLES)[number]["id"];

type StyleLabels = { label: string; defaultStyle: string; help: string };

// Labels for the export dialog's layout picker, in every shipped locale.
// Platform names are proper nouns and stay untranslated.
const LABELS: Record<Locale, StyleLabels> = {
  en: {
    label: "Report layout",
    defaultStyle: "ScopeWeaver (default)",
    help: "Platform layouts follow each platform's submission form, in English. Sections the stored report lacks are marked TODO.",
  },
  ko: {
    label: "보고서 형식",
    defaultStyle: "ScopeWeaver(기본)",
    help: "플랫폼 형식은 각 플랫폼의 제출 양식을 영어로 따릅니다. 저장된 보고서에 없는 섹션은 TODO로 표시됩니다.",
  },
  es: {
    label: "Formato del informe",
    defaultStyle: "ScopeWeaver (predeterminado)",
    help: "Los formatos de plataforma siguen el formulario de envío de cada plataforma, en inglés. Las secciones que faltan en el informe guardado se marcan como TODO.",
  },
  ja: {
    label: "レポート形式",
    defaultStyle: "ScopeWeaver（既定）",
    help: "プラットフォーム形式は各プラットフォームの提出フォームに英語で従います。保存済みレポートにないセクションは TODO と表示されます。",
  },
  "zh-Hans": {
    label: "报告格式",
    defaultStyle: "ScopeWeaver（默认）",
    help: "平台格式按各平台的提交表单以英文生成。已保存报告中缺少的部分会标记为 TODO。",
  },
  "zh-Hant": {
    label: "報告格式",
    defaultStyle: "ScopeWeaver（預設）",
    help: "平台格式依各平台的提交表單以英文產生。已儲存報告中缺少的部分會標記為 TODO。",
  },
};

export function exportStyleLabels(locale: Locale): StyleLabels {
  return LABELS[locale] ?? LABELS.en;
}
