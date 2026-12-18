"use client";

import * as React from "react";

import Link from "next/link";

import { CrosshairIcon, DownloadIcon, ExternalLinkIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";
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
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import type { ZeroDayHunt, ZeroDayHuntStatus } from "@/lib/types";

import { FINDING_EXPORT_STYLES } from "../findings/_components/export-style";

const POLL_MS = 5000;

export default function ZeroDayPage() {
  const { t } = useI18n();
  const [hunts, setHunts] = React.useState<ZeroDayHunt[]>([]);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      setHunts(await api.zeroDayHunts());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  // Poll while any hunt is still fetching / unpacking / decompiling.
  const preparing = hunts.some((h) => h.status === "preparing");
  React.useEffect(() => {
    if (!preparing) return;
    const id = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(id);
  }, [preparing, load]);

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl">
          <CrosshairIcon className="size-5" /> {t("zeroday.title")}
        </h1>
        <p className="max-w-3xl text-muted-foreground text-sm">{t("zeroday.subtitle")}</p>
      </div>
      <NewHuntCard onStarted={() => void load()} />
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>{t("zeroday.hunts")}</CardTitle>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon /> {t("zeroday.refresh")}
          </Button>
        </CardHeader>
        <CardContent>
          {hunts.length === 0 ? (
            <p className="text-muted-foreground text-sm">{loading ? t("common.loading") : t("zeroday.empty")}</p>
          ) : (
            <HuntTable hunts={hunts} />
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function NewHuntCard({ onStarted }: { onStarted: () => void }) {
  const { t } = useI18n();
  const [source, setSource] = React.useState<"github" | "upload">("github");
  const [repoUrl, setRepoUrl] = React.useState("");
  const [ref, setRef] = React.useState("");
  const [patchRef, setPatchRef] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [name, setName] = React.useState("");
  const [platform, setPlatform] = React.useState<string>("github");
  const [notes, setNotes] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (source === "github" && !repoUrl.trim()) {
      toast.error(t("zeroday.repoRequired"));
      return;
    }
    if (source === "upload" && !file) {
      toast.error(t("zeroday.fileRequired"));
      return;
    }
    setBusy(true);
    try {
      await api.startZeroDayHunt({
        source,
        repoUrl: source === "github" ? repoUrl.trim() : undefined,
        ref: source === "github" ? ref.trim() : undefined,
        patchRef: source === "github" ? patchRef.trim() : undefined,
        file: source === "upload" ? (file ?? undefined) : undefined,
        name: name.trim(),
        platform,
        notes: notes.trim(),
      });
      toast.success(t("zeroday.started"));
      setRepoUrl("");
      setRef("");
      setPatchRef("");
      setFile(null);
      setName("");
      setNotes("");
      if (fileInput.current) fileInput.current.value = "";
      onStarted();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("zeroday.newHunt")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form className="grid gap-4 md:grid-cols-2" onSubmit={(e) => void submit(e)}>
          <div className="flex flex-col gap-2 md:col-span-2">
            <Label>{t("zeroday.sourceLabel")}</Label>
            <Tabs value={source} onValueChange={(v) => setSource(v as "github" | "upload")}>
              <TabsList>
                <TabsTrigger value="github">{t("zeroday.sourceGithub")}</TabsTrigger>
                <TabsTrigger value="upload">{t("zeroday.sourceUpload")}</TabsTrigger>
              </TabsList>
            </Tabs>
          </div>
          {source === "github" ? (
            <>
              <div className="flex flex-col gap-2">
                <Label htmlFor="zd-repo">{t("zeroday.repoUrl")}</Label>
                <Input
                  id="zd-repo"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo"
                  autoComplete="off"
                />
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="zd-ref">{t("zeroday.ref")}</Label>
                <Input id="zd-ref" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="main" />
              </div>
              <div className="flex flex-col gap-2 md:col-span-2">
                <Label htmlFor="zd-patch-ref">{t("zeroday.patchRef")}</Label>
                <Input
                  id="zd-patch-ref"
                  value={patchRef}
                  onChange={(e) => setPatchRef(e.target.value)}
                  placeholder="v1.2.4"
                  autoComplete="off"
                />
                <p className="text-muted-foreground text-xs">{t("zeroday.patchRefHelp")}</p>
              </div>
            </>
          ) : (
            <div className="flex flex-col gap-2 md:col-span-2">
              <Label htmlFor="zd-file">{t("zeroday.file")}</Label>
              <Input id="zd-file" ref={fileInput} type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              <span className="text-muted-foreground text-xs">{t("zeroday.fileHelp")}</span>
            </div>
          )}
          <div className="flex flex-col gap-2">
            <Label htmlFor="zd-name">{t("zeroday.name")}</Label>
            <Input id="zd-name" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="flex flex-col gap-2">
            <Label>{t("zeroday.platform")}</Label>
            <Select value={platform} onValueChange={(v) => setPlatform(String(v))}>
              <SelectTrigger aria-label={t("zeroday.platform")} className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FINDING_EXPORT_STYLES.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-2 md:col-span-2">
            <Label htmlFor="zd-notes">{t("zeroday.notes")}</Label>
            <Textarea
              id="zd-notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t("zeroday.notesPlaceholder")}
              rows={3}
            />
          </div>
          <div className="flex flex-col gap-3 md:col-span-2 md:flex-row md:items-center md:justify-between">
            <p className="flex items-start gap-2 text-muted-foreground text-xs">
              <ShieldCheckIcon className="mt-0.5 size-4 shrink-0" /> {t("zeroday.localOnly")}
            </p>
            <Button type="submit" disabled={busy}>
              <CrosshairIcon /> {busy ? t("zeroday.starting") : t("zeroday.start")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function StatusBadge({ status }: { status: ZeroDayHuntStatus }) {
  const { t } = useI18n();
  if (status === "running") return <Badge>{t("zeroday.statusRunning")}</Badge>;
  if (status === "failed") return <Badge variant="destructive">{t("zeroday.statusFailed")}</Badge>;
  return <Badge variant="secondary">{t("zeroday.statusPreparing")}</Badge>;
}

function HuntTable({ hunts }: { hunts: ZeroDayHunt[] }) {
  const { t, locale } = useI18n();
  const [downloading, setDownloading] = React.useState<string | null>(null);

  const download = async (h: ZeroDayHunt) => {
    if (!h.task_id) return;
    setDownloading(h.id);
    try {
      await api.exportFindings({
        format: "md-single",
        style: h.platform,
        scope: "filtered",
        filters: { task: h.task_id },
      });
    } catch (e) {
      toast.error(t("zeroday.reportFailed", { error: (e as Error).message }));
    } finally {
      setDownloading(null);
    }
  };

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t("zeroday.colTarget")}</TableHead>
          <TableHead>{t("zeroday.colStatus")}</TableHead>
          <TableHead>{t("zeroday.colCreated")}</TableHead>
          <TableHead className="text-right">{t("zeroday.colActions")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {hunts.map((h) => {
          const src =
            h.source.kind === "github"
              ? `${h.source.repo_url ?? ""}${h.source.ref ? `@${h.source.ref}` : ""}${h.source.patch_ref ? ` → ${h.source.patch_ref}` : ""}`
              : `${h.source.file_name ?? ""}${h.artifact_kind ? ` (${h.artifact_kind})` : ""}`;
          const steps = h.steps ?? [];
          return (
            <TableRow key={h.id} className="align-top">
              <TableCell className="max-w-xl whitespace-normal">
                <div className="font-medium">{h.name}</div>
                <div className="break-all text-muted-foreground text-xs">{src}</div>
                <div className="text-muted-foreground text-xs">{t("zeroday.dir", { path: h.dir })}</div>
                {steps.length > 0 && (
                  <details className="mt-1 text-xs">
                    <summary className="cursor-pointer text-muted-foreground">{t("zeroday.steps")}</summary>
                    <ul className="mt-1 flex flex-col gap-1">
                      {steps.map((s) => (
                        <li key={`${s.at}-${s.kind}-${s.detail}`} className="break-all">
                          <span className={s.ok ? "text-foreground" : "text-muted-foreground"}>
                            {s.ok ? "✓" : "○"} {s.kind}
                          </span>{" "}
                          <span className="text-muted-foreground">
                            {s.detail}
                            {!s.ok && s.kind !== "error" ? ` (${t("zeroday.stepTodo")})` : ""}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                {h.error && (
                  <pre className="mt-1 whitespace-pre-wrap break-all text-destructive text-xs">{h.error}</pre>
                )}
              </TableCell>
              <TableCell>
                <StatusBadge status={h.status} />
              </TableCell>
              <TableCell className="text-muted-foreground text-xs">
                {new Date(h.created_at).toLocaleString(locale)}
              </TableCell>
              <TableCell className="whitespace-normal text-right">
                {h.task_id && (
                  <div className="flex flex-col items-end gap-2">
                    <div className="flex justify-end gap-2">
                      <Button asChild variant="outline" size="sm">
                        <Link href={`/function/tasks/detail?id=${encodeURIComponent(h.task_id)}`}>
                          <ExternalLinkIcon /> {t("zeroday.openTask")}
                        </Link>
                      </Button>
                      <Button size="sm" onClick={() => void download(h)} disabled={downloading === h.id}>
                        <DownloadIcon /> {t("zeroday.downloadReport")}
                      </Button>
                    </div>
                    <span className="max-w-xs text-muted-foreground text-xs">{t("zeroday.noFindingsHint")}</span>
                  </div>
                )}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
