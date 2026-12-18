"use client";

import * as React from "react";

import Link from "next/link";

import {
  CrosshairIcon,
  ExternalLinkIcon,
  FileCode2Icon,
  RadarIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import type { JsRecon, JsReconLibrary, JsReconReport } from "@/lib/types";

import { FINDING_EXPORT_STYLES } from "../findings/_components/export-style";

const POLL_MS = 4000;

export default function JsReconPage() {
  const { t } = useI18n();
  const [recons, setRecons] = React.useState<JsRecon[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [openId, setOpenId] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      setRecons(await api.jsRecons());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const running = recons.some((r) => r.status === "running");
  React.useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(id);
  }, [running, load]);

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl">
          <RadarIcon className="size-5" /> {t("jsRecon.title")}
        </h1>
        <p className="max-w-3xl text-muted-foreground text-sm">{t("jsRecon.subtitle")}</p>
      </div>
      <NewReconCard
        onStarted={(r) => {
          setOpenId(r.id);
          void load();
        }}
      />
      {openId && (
        <ReconDetail
          id={openId}
          key={openId}
          onClose={() => setOpenId(null)}
          onChanged={() => void load()}
          listStatus={recons.find((r) => r.id === openId)?.status}
        />
      )}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>{t("jsRecon.recons")}</CardTitle>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon /> {t("jsRecon.refresh")}
          </Button>
        </CardHeader>
        <CardContent>
          {recons.length === 0 ? (
            <p className="text-muted-foreground text-sm">{loading ? t("common.loading") : t("jsRecon.empty")}</p>
          ) : (
            <ReconTable recons={recons} onOpen={setOpenId} />
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function NewReconCard({ onStarted }: { onStarted: (r: JsRecon) => void }) {
  const { t } = useI18n();
  const [url, setUrl] = React.useState("");
  const [mode, setMode] = React.useState<"manual" | "auto">("manual");
  const [maxScripts, setMaxScripts] = React.useState("80");
  const [platform, setPlatform] = React.useState("github");
  const [cookie, setCookie] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      toast.error(t("jsRecon.urlRequired"));
      return;
    }
    setBusy(true);
    try {
      const r = await api.startJsRecon({
        url: url.trim(),
        mode,
        max_scripts: Number.parseInt(maxScripts, 10) || 80,
        platform,
        cookie: cookie.trim() || undefined,
        notes: notes.trim() || undefined,
      });
      toast.success(t("jsRecon.started"));
      setCookie("");
      onStarted(r);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("jsRecon.newRecon")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form className="grid gap-4 md:grid-cols-2" onSubmit={(e) => void submit(e)}>
          <div className="flex flex-col gap-2 md:col-span-2">
            <Label htmlFor="jr-url">{t("jsRecon.url")}</Label>
            <Input
              id="jr-url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://app.example.com/"
              autoComplete="off"
            />
          </div>
          <div className="flex flex-col gap-2 md:col-span-2">
            <Label>{t("jsRecon.mode")}</Label>
            <Tabs value={mode} onValueChange={(v) => setMode(v as "manual" | "auto")}>
              <TabsList>
                <TabsTrigger value="manual">{t("jsRecon.modeManual")}</TabsTrigger>
                <TabsTrigger value="auto">{t("jsRecon.modeAuto")}</TabsTrigger>
              </TabsList>
            </Tabs>
            <span className="text-muted-foreground text-xs">
              {mode === "auto" ? t("jsRecon.modeAutoHelp") : t("jsRecon.modeManualHelp")}
            </span>
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="jr-max">{t("jsRecon.maxScripts")}</Label>
            <Input
              id="jr-max"
              type="number"
              min={1}
              max={300}
              value={maxScripts}
              onChange={(e) => setMaxScripts(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label>{t("jsRecon.platform")}</Label>
            <Select value={platform} onValueChange={(v) => setPlatform(String(v))}>
              <SelectTrigger aria-label={t("jsRecon.platform")} className="w-full">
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
          <div className="flex flex-col gap-2">
            <Label htmlFor="jr-cookie">{t("jsRecon.cookie")}</Label>
            <Input
              id="jr-cookie"
              value={cookie}
              onChange={(e) => setCookie(e.target.value)}
              placeholder="session=…"
              autoComplete="off"
            />
            <span className="text-muted-foreground text-xs">{t("jsRecon.cookieHelp")}</span>
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="jr-notes">{t("jsRecon.notes")}</Label>
            <Textarea id="jr-notes" value={notes} onChange={(e) => setNotes(e.target.value)} rows={2} />
          </div>
          <div className="flex flex-col gap-3 md:col-span-2 md:flex-row md:items-center md:justify-between">
            <p className="flex items-start gap-2 text-muted-foreground text-xs">
              <ShieldCheckIcon className="mt-0.5 size-4 shrink-0" /> {t("jsRecon.authorizedOnly")}
            </p>
            <Button type="submit" disabled={busy}>
              <RadarIcon /> {busy ? t("jsRecon.starting") : t("jsRecon.start")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function StatusBadge({ status }: { status: JsRecon["status"] }) {
  const { t } = useI18n();
  if (status === "done") return <Badge>{t("jsRecon.statusDone")}</Badge>;
  if (status === "failed") return <Badge variant="destructive">{t("jsRecon.statusFailed")}</Badge>;
  return <Badge variant="secondary">{t("jsRecon.statusRunning")}</Badge>;
}

function ReconTable({ recons, onOpen }: { recons: JsRecon[]; onOpen: (id: string) => void }) {
  const { t, locale } = useI18n();
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t("jsRecon.colTarget")}</TableHead>
          <TableHead>{t("jsRecon.colStatus")}</TableHead>
          <TableHead>{t("jsRecon.colStats")}</TableHead>
          <TableHead>{t("jsRecon.colCreated")}</TableHead>
          <TableHead className="text-right" />
        </TableRow>
      </TableHeader>
      <TableBody>
        {recons.map((r) => (
          <TableRow key={r.id}>
            <TableCell className="max-w-md whitespace-normal break-all">
              <div className="font-medium">{r.target}</div>
              <div className="text-muted-foreground text-xs">
                {r.mode === "auto" ? t("jsRecon.modeAuto") : t("jsRecon.modeManual")}
              </div>
              {r.error && <div className="text-destructive text-xs">{r.error}</div>}
            </TableCell>
            <TableCell>
              <StatusBadge status={r.status} />
            </TableCell>
            <TableCell className="text-muted-foreground text-xs">
              {t("jsRecon.stats", {
                files: r.files,
                endpoints: r.endpoints,
                secrets: r.secrets,
                libraries: r.libraries?.length ?? 0,
              })}
            </TableCell>
            <TableCell className="text-muted-foreground text-xs">
              {new Date(r.created_at).toLocaleString(locale)}
            </TableCell>
            <TableCell className="text-right">
              <Button variant="outline" size="sm" onClick={() => onOpen(r.id)}>
                {t("jsRecon.open")}
              </Button>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

type LibEdit = { checked: boolean; repo: string; ref: string };

function libKey(l: JsReconLibrary) {
  return l.package ?? l.name;
}

function ReconDetail({
  id,
  onClose,
  onChanged,
  listStatus,
}: {
  id: string;
  onClose: () => void;
  onChanged: () => void;
  listStatus?: JsRecon["status"];
}) {
  const { t } = useI18n();
  const [recon, setRecon] = React.useState<JsRecon | null>(null);
  const [report, setReport] = React.useState<JsReconReport | null>(null);
  const [edits, setEdits] = React.useState<Record<string, LibEdit>>({});
  const [busy, setBusy] = React.useState(false);
  const [apiOnly, setApiOnly] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const r = await api.jsRecon(id);
      setRecon(r.recon);
      setReport(r.report);
      setEdits((prev) => {
        const next = { ...prev };
        for (const l of r.recon.libraries ?? []) {
          const k = libKey(l);
          if (!next[k]) next[k] = { checked: false, repo: l.repo_url ?? "", ref: l.ref ?? "" };
        }
        return next;
      });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, [id]);

  // Reload when mounted and whenever the list shows a status change.
  // biome-ignore lint/correctness/useExhaustiveDependencies: listStatus is the trigger, not an input
  React.useEffect(() => {
    void load();
  }, [load, listStatus]);

  if (!recon) return null;
  const libs = recon.libraries ?? [];
  const hunts = recon.hunts ?? [];
  const selected = libs.filter((l) => edits[libKey(l)]?.checked && edits[libKey(l)]?.repo);

  const huntSelected = async () => {
    setBusy(true);
    try {
      const r = await api.jsReconHunts(
        recon.id,
        selected.map((l) => {
          const e = edits[libKey(l)];
          return { package: l.package, name: l.name, repo_url: e.repo.trim(), ref: e.ref.trim(), version: l.version };
        }),
      );
      const failed = r.hunts.filter((h) => h.error);
      if (failed.length) toast.error(failed.map((h) => `${h.name}: ${h.error}`).join("\n"));
      const ok = r.hunts.length - failed.length;
      if (ok) toast.success(t("jsRecon.huntsStarted", { count: ok }));
      setRecon(r.recon);
      setEdits((prev) => Object.fromEntries(Object.entries(prev).map(([k, v]) => [k, { ...v, checked: false }])));
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const analyze = async () => {
    setBusy(true);
    try {
      const r = await api.jsReconAnalyze(recon.id);
      setRecon(r.recon);
      toast.success(t("jsRecon.analyzeStarted"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const endpoints = (report?.endpoints ?? []).filter((e) => !apiOnly || e.api);

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="flex min-w-0 flex-col gap-1">
          <CardTitle className="flex items-center gap-2 break-all">
            {recon.target} <StatusBadge status={recon.status} />
          </CardTitle>
          <span className="text-muted-foreground text-xs">{t("jsRecon.savedIn", { path: recon.dir })}</span>
          {recon.error && <span className="text-destructive text-xs">{recon.error}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {recon.analysis_task_id ? (
            <Button asChild variant="outline" size="sm">
              <Link href={`/function/tasks/detail?id=${encodeURIComponent(recon.analysis_task_id)}`}>
                <ExternalLinkIcon /> {t("jsRecon.openTask")}
              </Link>
            </Button>
          ) : (
            <Button
              size="sm"
              onClick={() => void analyze()}
              disabled={busy || recon.status !== "done"}
              title={t("jsRecon.analyzeHelp")}
            >
              <CrosshairIcon /> {t("jsRecon.analyze")}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={onClose} aria-label={t("jsRecon.close")}>
            <XIcon />
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {recon.status === "running" ? (
          <p className="text-muted-foreground text-sm">{t("jsRecon.statusRunning")}…</p>
        ) : (
          <Tabs defaultValue="libraries">
            <TabsList className="flex-wrap">
              <TabsTrigger value="libraries">{t("jsRecon.tabLibraries", { count: libs.length })}</TabsTrigger>
              <TabsTrigger value="endpoints">
                {t("jsRecon.tabEndpoints", { count: report?.endpoints.length ?? 0 })}
              </TabsTrigger>
              <TabsTrigger value="secrets">
                {t("jsRecon.tabSecrets", { count: report?.secrets.length ?? 0 })}
              </TabsTrigger>
              <TabsTrigger value="domains">
                {t("jsRecon.tabDomains", { count: report?.domains.length ?? 0 })}
              </TabsTrigger>
              <TabsTrigger value="files">{t("jsRecon.tabFiles", { count: report?.files.length ?? 0 })}</TabsTrigger>
            </TabsList>
            <TabsContent value="libraries" className="flex flex-col gap-3 pt-3">
              <p className="text-muted-foreground text-xs">{t("jsRecon.selectHint")}</p>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8" />
                    <TableHead>{t("jsRecon.colLibrary")}</TableHead>
                    <TableHead>{t("jsRecon.colVersion")}</TableHead>
                    <TableHead>{t("jsRecon.colRepo")}</TableHead>
                    <TableHead className="w-40">{t("jsRecon.colTag")}</TableHead>
                    <TableHead>{t("jsRecon.colHunt")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {libs.map((l) => {
                    const k = libKey(l);
                    const e = edits[k] ?? { checked: false, repo: "", ref: "" };
                    const set = (patch: Partial<LibEdit>) => setEdits((prev) => ({ ...prev, [k]: { ...e, ...patch } }));
                    const hunt = hunts.filter((h) => (h.package === "" ? h.name : h.package) === k).at(-1);
                    return (
                      <TableRow key={k} className="align-top">
                        <TableCell>
                          <Checkbox
                            checked={e.checked}
                            disabled={!e.repo}
                            onCheckedChange={(v) => set({ checked: v === true })}
                            aria-label={l.name}
                          />
                        </TableCell>
                        <TableCell className="whitespace-normal">
                          <div className="font-medium">{l.name}</div>
                          {l.package && l.package !== l.name.toLowerCase() && (
                            <div className="font-mono text-muted-foreground text-xs">{l.package}</div>
                          )}
                          <details className="text-xs">
                            <summary className="cursor-pointer text-muted-foreground">
                              {t("jsRecon.colDetected")}
                            </summary>
                            <ul className="mt-1 break-all text-muted-foreground">
                              {l.sources.map((s) => (
                                <li key={s}>{s}</li>
                              ))}
                            </ul>
                          </details>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {l.version || <span className="text-muted-foreground">{t("jsRecon.versionUnknown")}</span>}
                        </TableCell>
                        <TableCell className="min-w-56">
                          <Input
                            value={e.repo}
                            onChange={(ev) => set({ repo: ev.target.value })}
                            placeholder={t("jsRecon.repoUnknown")}
                            className="h-8 font-mono text-xs"
                          />
                        </TableCell>
                        <TableCell>
                          <Input
                            value={e.ref}
                            onChange={(ev) => set({ ref: ev.target.value })}
                            placeholder={l.version ? `v${l.version}` : "main"}
                            className="h-8 font-mono text-xs"
                          />
                        </TableCell>
                        <TableCell className="whitespace-normal text-xs">
                          {hunt?.hunt_id && (
                            <Link href="/function/zeroday" className="text-primary underline-offset-2 hover:underline">
                              {t("jsRecon.huntStarted")} {hunt.auto ? `(${t("jsRecon.modeAuto")})` : ""}
                            </Link>
                          )}
                          {hunt?.error && <span className="text-destructive">{hunt.error}</span>}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              <div className="flex flex-wrap items-center justify-end gap-2">
                {hunts.some((h) => h.hunt_id) && (
                  <Button asChild variant="outline" size="sm">
                    <Link href="/function/zeroday">
                      <ExternalLinkIcon /> {t("jsRecon.openHunts")}
                    </Link>
                  </Button>
                )}
                <Button size="sm" onClick={() => void huntSelected()} disabled={busy || selected.length === 0}>
                  <CrosshairIcon />{" "}
                  {busy ? t("jsRecon.hunting") : t("jsRecon.huntSelected", { count: selected.length })}
                </Button>
              </div>
            </TabsContent>
            <TabsContent value="endpoints" className="flex flex-col gap-3 pt-3">
              <Label className="flex items-center gap-2 text-sm">
                <Checkbox checked={apiOnly} onCheckedChange={(v) => setApiOnly(v === true)} /> {t("jsRecon.apiOnly")}
              </Label>
              <div className="max-h-[480px] overflow-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("jsRecon.colEndpoint")}</TableHead>
                      <TableHead className="w-20 text-right">#</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {endpoints.map((e) => (
                      <TableRow key={e.value}>
                        <TableCell className="break-all font-mono text-xs">
                          {e.api && (
                            <Badge variant="secondary" className="mr-2">
                              API
                            </Badge>
                          )}
                          {e.value}
                        </TableCell>
                        <TableCell className="text-right text-xs">{e.count}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </TabsContent>
            <TabsContent value="secrets" className="pt-3">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("jsRecon.colKind")}</TableHead>
                    <TableHead>{t("jsRecon.colEndpoint")}</TableHead>
                    <TableHead>{t("jsRecon.colFile")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(report?.secrets ?? []).map((s) => (
                    <TableRow key={`${s.kind}|${s.masked}|${s.file}`}>
                      <TableCell>
                        <Badge variant="destructive">{s.kind}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{s.masked}</TableCell>
                      <TableCell className="max-w-md break-all text-muted-foreground text-xs">{s.file}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TabsContent>
            <TabsContent value="domains" className="pt-3">
              <div className="flex flex-wrap gap-1">
                {(report?.domains ?? []).map((d) => (
                  <Badge key={d} variant="outline" className="font-mono">
                    {d}
                  </Badge>
                ))}
              </div>
            </TabsContent>
            <TabsContent value="files" className="pt-3">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("jsRecon.colUrl")}</TableHead>
                    <TableHead className="w-24">{t("jsRecon.colSize")}</TableHead>
                    <TableHead>{t("jsRecon.colMap")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(report?.files ?? []).map((f) => (
                    <TableRow key={f.url}>
                      <TableCell className="max-w-xl whitespace-normal break-all font-mono text-xs">
                        <FileCode2Icon className="mr-1 inline size-3" />
                        {f.url}
                        {f.third_party && (
                          <Badge variant="outline" className="ml-2">
                            {t("jsRecon.thirdParty")}
                          </Badge>
                        )}
                        {f.error && <span className="ml-2 text-destructive">{f.error}</span>}
                      </TableCell>
                      <TableCell className="text-xs">{(f.size / 1024).toFixed(1)} KB</TableCell>
                      <TableCell className="text-xs">
                        {f.source_map ? t("jsRecon.mapRecovered", { count: f.map_sources ?? 0 }) : "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TabsContent>
          </Tabs>
        )}
      </CardContent>
    </Card>
  );
}
