"use client";

import * as React from "react";

import { CloudIcon, DownloadIcon, FileCodeIcon, PlayIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type MessageKey, useI18n } from "@/i18n";
import { api } from "@/lib/api";
import type { CloudAuditKind, CloudAuditResult, CloudAuditSeverity } from "@/lib/types";

const SEVERITIES: CloudAuditSeverity[] = ["critical", "high", "medium", "low", "info"];

const SEV_KEY: Record<CloudAuditSeverity, MessageKey> = {
  critical: "cloudAudit.sevCritical",
  high: "cloudAudit.sevHigh",
  medium: "cloudAudit.sevMedium",
  low: "cloudAudit.sevLow",
  info: "cloudAudit.sevInfo",
};

const SEV_CLASS: Record<CloudAuditSeverity, string> = {
  critical: "bg-red-600 text-white hover:bg-red-600",
  high: "bg-orange-500 text-white hover:bg-orange-500",
  medium: "bg-amber-400 text-black hover:bg-amber-400",
  low: "bg-sky-500 text-white hover:bg-sky-500",
  info: "bg-muted text-muted-foreground hover:bg-muted",
};

const HELP_KEY: Record<CloudAuditKind, MessageKey> = {
  iam: "cloudAudit.helpIam",
  k8s: "cloudAudit.helpK8s",
  terraform: "cloudAudit.helpTerraform",
  storage: "cloudAudit.helpStorage",
};

const SAMPLES: Record<CloudAuditKind, string> = {
  iam: JSON.stringify(
    {
      entities: [
        {
          name: "ci-deployer",
          type: "user",
          policies: [{ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] }],
        },
        {
          name: "support",
          type: "user",
          policies: [{ Statement: [{ Effect: "Allow", Action: ["iam:CreateAccessKey", "s3:Get*"], Resource: "*" }] }],
        },
      ],
    },
    null,
    2,
  ),
  k8s: JSON.stringify(
    {
      kind: "List",
      items: [
        {
          kind: "ClusterRole",
          metadata: { name: "pod-runner" },
          rules: [{ apiGroups: [""], resources: ["pods", "secrets"], verbs: ["create", "get", "list"] }],
        },
        {
          kind: "ClusterRoleBinding",
          metadata: { name: "ci" },
          roleRef: { kind: "ClusterRole", name: "pod-runner" },
          subjects: [{ kind: "ServiceAccount", name: "ci", namespace: "build" }],
        },
      ],
    },
    null,
    2,
  ),
  terraform: `resource "aws_s3_bucket_acl" "logs" {
  bucket = "company-logs"
  acl    = "public-read"
}

resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
  storage: "s3://example-bucket\noss://example-bucket@cn-hangzhou\ngs://example-bucket",
};

function download(name: string, body: string, type: string) {
  const url = URL.createObjectURL(new Blob([body], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function toMarkdown(r: CloudAuditResult): string {
  const lines = [`# Cloud audit — ${r.kind}${r.provider ? ` (${r.provider})` : ""}`, ""];
  lines.push(SEVERITIES.map((s) => `${s}: ${r.summary[s] ?? 0}`).join(" · "), "");
  lines.push("| Severity | Resource | Issue | Rule |", "|---|---|---|---|");
  for (const f of r.findings) {
    const issue = f.detail ? `${f.title} — ${f.detail}` : f.title;
    lines.push(`| ${f.severity} | \`${f.resource}\` | ${issue.replaceAll("|", "\\|")} | \`${f.rule_id}\` |`);
  }
  if (r.paths?.length) {
    lines.push("", "## Privilege escalation paths", "");
    for (const p of r.paths) lines.push(`- ${p.join(" → ")}`);
  }
  return `${lines.join("\n")}\n`;
}

export default function CloudAuditPage() {
  const { t } = useI18n();
  const [kind, setKind] = React.useState<CloudAuditKind>("iam");
  const [provider, setProvider] = React.useState("auto");
  const [content, setContent] = React.useState("");
  const [files, setFiles] = React.useState<{ name: string; content: string }[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<CloudAuditResult | null>(null);

  const switchKind = (k: CloudAuditKind) => {
    setKind(k);
    setContent("");
    setFiles([]);
    setResult(null);
  };

  const pickFiles = async (list: FileList | null) => {
    if (!list) return;
    const read = await Promise.all(Array.from(list).map(async (f) => ({ name: f.name, content: await f.text() })));
    setFiles(read);
  };

  const run = async () => {
    if (!content.trim() && files.length === 0) {
      toast.error(t("cloudAudit.inputRequired"));
      return;
    }
    setBusy(true);
    try {
      setResult(
        await api.cloudAudit({
          kind,
          provider: kind === "iam" && provider !== "auto" ? provider : undefined,
          content,
          files: kind === "terraform" ? files : undefined,
        }),
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl">
          <CloudIcon className="size-5" /> {t("cloudAudit.title")}
        </h1>
        <p className="max-w-3xl text-muted-foreground text-sm">{t("cloudAudit.subtitle")}</p>
      </div>
      <Card>
        <CardHeader>
          <Tabs value={kind} onValueChange={(v) => switchKind(v as CloudAuditKind)}>
            <TabsList className="flex-wrap">
              <TabsTrigger value="iam">{t("cloudAudit.tabIam")}</TabsTrigger>
              <TabsTrigger value="k8s">{t("cloudAudit.tabK8s")}</TabsTrigger>
              <TabsTrigger value="terraform">{t("cloudAudit.tabTerraform")}</TabsTrigger>
              <TabsTrigger value="storage">{t("cloudAudit.tabStorage")}</TabsTrigger>
            </TabsList>
          </Tabs>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <p className="text-muted-foreground text-sm">{t(HELP_KEY[kind])}</p>
          {kind === "iam" && (
            <div className="flex max-w-xs flex-col gap-2">
              <Label>{t("cloudAudit.provider")}</Label>
              <Select value={provider} onValueChange={(v) => setProvider(String(v))}>
                <SelectTrigger aria-label={t("cloudAudit.provider")} className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">{t("cloudAudit.providerAuto")}</SelectItem>
                  <SelectItem value="aws">AWS IAM</SelectItem>
                  <SelectItem value="aliyun">Aliyun RAM</SelectItem>
                  <SelectItem value="tencent">Tencent CAM</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}
          {kind === "terraform" && (
            <div className="flex flex-col gap-2">
              <Label htmlFor="ca-files">{t("cloudAudit.files")}</Label>
              <Input
                id="ca-files"
                type="file"
                multiple
                accept=".tf,.hcl,.json"
                onChange={(e) => void pickFiles(e.target.files)}
              />
              {files.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {files.map((f) => (
                    <Badge key={f.name} variant="outline">
                      <FileCodeIcon /> {f.name}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          )}
          <div className="flex flex-col gap-2">
            <Label htmlFor="ca-input">{t("cloudAudit.input")}</Label>
            <Textarea
              id="ca-input"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              rows={12}
              className="font-mono text-xs"
              spellCheck={false}
            />
          </div>
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <p className="flex items-start gap-2 text-muted-foreground text-xs">
              <ShieldAlertIcon className="size-4 shrink-0" /> {t("cloudAudit.authorizedOnly")}
            </p>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => setContent(SAMPLES[kind])}>
                {t("cloudAudit.loadSample")}
              </Button>
              <Button onClick={() => void run()} disabled={busy}>
                <PlayIcon /> {busy ? t("cloudAudit.analyzing") : t("cloudAudit.analyze")}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
      {result && <ResultCard result={result} />}
    </div>
  );
}

function pathBadgeVariant(i: number, n: number): "destructive" | "secondary" | "outline" {
  if (i === n - 1) return "destructive";
  if (i === 0) return "secondary";
  return "outline";
}

function ResultCard({ result }: { result: CloudAuditResult }) {
  const { t } = useI18n();
  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="flex flex-col gap-2">
          <CardTitle>{t("cloudAudit.results")}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            {SEVERITIES.map((s) => (
              <Badge key={s} className={SEV_CLASS[s]}>
                {t(SEV_KEY[s])}: {result.summary[s] ?? 0}
              </Badge>
            ))}
            {result.provider && (
              <span className="text-muted-foreground text-xs">
                {t("cloudAudit.detectedProvider", { provider: result.provider })}
              </span>
            )}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() =>
              download(`cloud-audit-${result.kind}.json`, JSON.stringify(result, null, 2), "application/json")
            }
          >
            <DownloadIcon /> {t("cloudAudit.exportJson")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => download(`cloud-audit-${result.kind}.md`, toMarkdown(result), "text/markdown")}
          >
            <DownloadIcon /> {t("cloudAudit.exportMarkdown")}
          </Button>
          {result.dot && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => download(`cloud-audit-${result.kind}.dot`, result.dot ?? "", "text/vnd.graphviz")}
            >
              <DownloadIcon /> {t("cloudAudit.exportDot")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {result.warnings && result.warnings.length > 0 && (
          <div className="rounded-md border border-amber-400/50 bg-amber-50/50 p-3 text-sm dark:bg-amber-950/20">
            <div className="mb-1 font-medium">{t("cloudAudit.warnings")}</div>
            <ul className="list-disc pl-5">
              {result.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </div>
        )}
        {result.findings.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("cloudAudit.noFindings")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-28">{t("cloudAudit.colSeverity")}</TableHead>
                <TableHead>{t("cloudAudit.colResource")}</TableHead>
                <TableHead>{t("cloudAudit.colIssue")}</TableHead>
                <TableHead>{t("cloudAudit.colRule")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {result.findings.map((f) => (
                <TableRow key={`${f.rule_id}|${f.resource}`}>
                  <TableCell>
                    <Badge className={SEV_CLASS[f.severity]}>{t(SEV_KEY[f.severity])}</Badge>
                  </TableCell>
                  <TableCell className="max-w-xs break-all font-mono text-xs">{f.resource}</TableCell>
                  <TableCell className="whitespace-normal">
                    <div>{f.title}</div>
                    {f.detail && <div className="text-muted-foreground text-xs">{f.detail}</div>}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{f.rule_id}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        {(result.kind === "iam" || result.kind === "k8s") && (
          <div className="flex flex-col gap-2">
            <div className="font-medium">{t("cloudAudit.paths")}</div>
            {result.paths && result.paths.length > 0 ? (
              <ul className="flex flex-col gap-1">
                {result.paths.map((p) => (
                  <li key={p.join("→")} className="flex flex-wrap items-center gap-1 font-mono text-xs">
                    {p.map((n, i) => (
                      <React.Fragment key={`${n}-${i.toString()}`}>
                        {i > 0 && <span className="text-muted-foreground">→</span>}
                        <Badge variant={pathBadgeVariant(i, p.length)} className="font-mono">
                          {n}
                        </Badge>
                      </React.Fragment>
                    ))}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-muted-foreground text-sm">{t("cloudAudit.noPaths")}</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
