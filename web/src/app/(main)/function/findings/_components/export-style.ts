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
