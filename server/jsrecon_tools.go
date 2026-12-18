package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/cskwork/scopeweaver/jsrecon"
	"github.com/cskwork/scopeweaver/locale"
	"github.com/cskwork/scopeweaver/patchdiff"
	"github.com/cskwork/scopeweaver/report"
	"github.com/cskwork/scopeweaver/scout"
)

const (
	jsReconToolDefaultScripts = 40
	jsReconToolMaxEndpoints   = 80
	jsReconToolMaxSecrets     = 30
)

// newJSReconRecord builds a manual-mode recon record; the UI handler and the
// agent tool share it so agent-run crawls also show on the JS recon page.
func newJSReconRecord(target, mode, platform, notes string, maxScripts int, lang locale.Lang) *jsReconRecord {
	now := time.Now().UTC()
	var b [3]byte
	_, _ = rand.Read(b[:])
	rec := &jsReconRecord{
		ID: "js-" + now.Format("20060102-150405") + "-" + hex.EncodeToString(b[:]), Target: target,
		Mode: mode, Platform: platform, Notes: truncateRunes(strings.TrimSpace(notes), 4000),
		MaxScripts: maxScripts, Status: reconRunning, CreatedAt: now, Language: lang,
		Libraries: []jsrecon.Library{}, Hunts: []jsReconHunt{},
	}
	rec.Dir = jsReconDirName + "/" + rec.ID
	return rec
}

// reconTools expose the JS recon and framework → 0-day flows to pentest agents
// (worker/auto), so a running engagement can crawl a target's JavaScript and
// open source-level 0-day hunts on the third-party code it depends on.
func (s *Server) reconTools(_ ...locale.Lang) []actool.CoreTool {
	return []actool.CoreTool{
		wrTool("js_recon",
			"Crawl an in-scope web target's JavaScript and analyse it for hunting: downloads every script (plus source maps, recovering the original sources), extracts API endpoints, external domains and masked secrets, and fingerprints third-party frameworks/libraries with their version, GitHub repository and matching git tag. "+
				"Blocks until the crawl finishes (usually under a few minutes) and returns a summary plus absolute paths to the saved files (js/, sources/, maps/, endpoints.txt, report.json) so you can read them with your file tools. "+
				"Use it only on targets inside the task scope. Next steps: review recovered sources for hidden routes, DOM sinks and secrets (skill cain-web-webpack-js-analysis), verify leads against the live target, and for a library worth source-level research call start_framework_zeroday_hunt with its repo_url and ref.",
			objSchema(map[string]any{
				"url":         strParam("Page URL to crawl (http/https), inside the task scope"),
				"max_scripts": map[string]any{"type": "integer", "description": "Maximum scripts to download (default 40, max 300)"},
				"cookie":      strParam("Optional Cookie header for an authenticated crawl; used for this crawl only and never stored"),
				"notes":       strParam("Optional focus notes saved with the recon (shown on the JS recon page)"),
			}, "url"),
			func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					URL        string `json:"url"`
					MaxScripts int    `json:"max_scripts"`
					Cookie     string `json:"cookie"`
					Notes      string `json:"notes"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
				}
				u, err := url.Parse(strings.TrimSpace(a.URL))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return actool.Errorf("url must be an http(s) URL"), nil
				}
				if a.MaxScripts <= 0 {
					a.MaxScripts = jsReconToolDefaultScripts
				}
				if a.MaxScripts > 300 {
					a.MaxScripts = 300
				}
				rec := newJSReconRecord(u.String(), "manual", string(report.StyleGitHub), a.Notes, a.MaxScripts, locale.FromContext(ctx))
				if err := s.saveJSRecon(rec); err != nil {
					return actool.Errorf(fmt.Sprintf("save recon: %v", err)), nil
				}
				s.runJSRecon(rec, strings.TrimSpace(a.Cookie))
				if rec.Status != reconDone {
					return actool.Errorf(fmt.Sprintf("crawl failed: %s", rec.Error)), nil
				}
				return jsonResult(s.jsReconToolSummary(rec))
			}),
		wrTool("start_framework_zeroday_hunt",
			"Open a source-level 0-day hunt on a third-party framework/library the target uses (normally one returned by js_recon). The exact version is cloned from GitHub to the local work directory, reviewed by agents, built and run locally with a harness, and each bug is proven with a local PoC only (never against the live target). "+
				"Runs in the background and shows on the 0-day hunt page; returns the hunt id and local directory. Pass recon_id to link the hunt to that recon and give the hunters the target's usage of the library.",
			objSchema(map[string]any{
				"repo_url":  strParam("GitHub repository URL, e.g. https://github.com/jquery/jquery"),
				"ref":       strParam("Git tag or branch matching the version the target runs (the ref from js_recon); empty = default branch"),
				"name":      strParam("Library name, e.g. jQuery"),
				"version":   strParam("Version the target runs, e.g. 3.4.1"),
				"package":   strParam("npm package name, if known"),
				"recon_id":  strParam("Optional js_recon id this library came from"),
				"patch_ref": strParam("Optional fixed version (tag/branch/commit) of a known security fix: the hunt diffs it against ref (or its parent commit when ref is empty), reproduces that 1-day locally and hunts unpatched variants"),
				"notes":     strParam("Optional extra focus for the hunters, e.g. how the target calls the library"),
			}, "repo_url"),
			func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					RepoURL  string `json:"repo_url"`
					Ref      string `json:"ref"`
					Name     string `json:"name"`
					Version  string `json:"version"`
					Package  string `json:"package"`
					ReconID  string `json:"recon_id"`
					PatchRef string `json:"patch_ref"`
					Notes    string `json:"notes"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
				}
				a.RepoURL, a.Ref, a.Version = strings.TrimSpace(a.RepoURL), strings.TrimSpace(a.Ref), strings.TrimSpace(a.Version)
				name := truncateRunes(strings.TrimSpace(a.Name), 80)
				if name == "" {
					name = strings.TrimSpace(a.Package)
				}
				a.PatchRef = strings.TrimSpace(a.PatchRef)
				if a.ReconID != "" && a.PatchRef == "" {
					rec, err := s.loadJSRecon(strings.TrimSpace(a.ReconID))
					if err != nil {
						return actool.Errorf(fmt.Sprintf("recon not found: %s", a.ReconID)), nil
					}
					if a.Notes != "" {
						rec.Notes = strings.TrimSpace(rec.Notes + "\n" + truncateRunes(a.Notes, 2000))
					}
					if name == "" {
						name = a.RepoURL
					}
					h := s.recordJSHunt(rec, a.Package, name, a.RepoURL, a.Ref, a.Version, false)
					_ = s.saveJSRecon(rec)
					if h.Error != "" {
						return actool.Errorf(fmt.Sprintf("%s", h.Error)), nil
					}
					return jsonResult(s.zeroDayToolResult(h.HuntID, a.RepoURL, a.Ref))
				}
				notes := "Third-party framework/library used by the engagement target"
				if name != "" {
					notes += ": " + name + libVersionSuffix(a.Version)
				}
				notes += ".\nBuild and run this exact version locally with a minimal harness that uses it the way the target does, prioritise bugs reachable from that usage, and prove each one with a local PoC against the harness only."
				if a.Notes != "" {
					notes += "\n" + truncateRunes(strings.TrimSpace(a.Notes), 4000)
				}
				h, err := s.startGitHubZeroDay(name+libVersionSuffix(a.Version), a.RepoURL, a.Ref, a.PatchRef, string(report.StyleGitHub), notes, locale.FromContext(ctx))
				if err != nil {
					return actool.Errorf(fmt.Sprintf("%v", err)), nil
				}
				return jsonResult(s.zeroDayToolResult(h.ID, a.RepoURL, a.Ref))
			}),
		roTool("check_patch_root_cause",
			"Deterministic hallucination check for a patch-diff hunt: give the hunt's changeset.json path and your root-cause statement with function/variable names in backticks; returns the names that do not appear anywhere in the patch. Rewrite the statement until unknown is empty.",
			objSchema(map[string]any{
				"changeset": strParam("Absolute path to <hunt dir>/patch/changeset.json"),
				"statement": strParam("Root-cause statement, symbols in backticks"),
			}, "changeset", "statement"),
			func(_ context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Changeset string `json:"changeset"`
					Statement string `json:"statement"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
				}
				root := filepath.Clean(s.zeroDayRoot()) + string(filepath.Separator)
				p := filepath.Clean(a.Changeset)
				if !strings.HasPrefix(p, root) || filepath.Base(p) != "changeset.json" {
					return actool.Errorf("changeset must be a patch/changeset.json inside the 0-day hunt directory"), nil
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("read changeset: %v", err)), nil
				}
				var cs patchdiff.ChangeSet
				if err := json.Unmarshal(b, &cs); err != nil {
					return actool.Errorf(fmt.Sprintf("parse changeset: %v", err)), nil
				}
				unknown := cs.UnknownSymbols(a.Statement)
				return jsonResult(map[string]any{"ok": len(unknown) == 0, "unknown": unknown, "patch_symbols": cs.Symbols})
			}),
		s.compareAccessTool(),
		s.scanImageTool(),
		roTool("scout_hypotheses",
			"Zero-token hypothesis generation (cain-agent scout): turns endpoints into a prioritised list of 'test <class> on <endpoint> because <signal>' with the first concrete check and the skill to load. Use it between recon and testing instead of loading every skill. Pass endpoints (URLs or paths, optionally 'POST /path'), or recon_id to use a js_recon result. Rules are conservative: endpoints without a signal yield nothing.",
			objSchema(map[string]any{
				"endpoints": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "URLs or paths, e.g. https://x.test/api/orders/12, POST /api/upload, /download?file=a.pdf"},
				"recon_id":  strParam("Optional js_recon id: use its extracted endpoints"),
				"max":       map[string]any{"type": "integer", "description": "Maximum hypotheses (default 40, max 200)"},
			}),
			func(_ context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Endpoints []string `json:"endpoints"`
					ReconID   string   `json:"recon_id"`
					Max       int      `json:"max"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
				}
				if a.ReconID != "" {
					rec, err := s.loadJSRecon(strings.TrimSpace(a.ReconID))
					if err != nil {
						return actool.Errorf(fmt.Sprintf("recon not found: %s", a.ReconID)), nil
					}
					a.Endpoints = append(a.Endpoints, s.jsReconEndpoints(rec)...)
				}
				if len(a.Endpoints) == 0 {
					return actool.Errorf("give endpoints or recon_id"), nil
				}
				if len(a.Endpoints) > 5000 {
					a.Endpoints = a.Endpoints[:5000]
				}
				if a.Max <= 0 {
					a.Max = 40
				}
				if a.Max > 200 {
					a.Max = 200
				}
				hs := scout.Generate(a.Endpoints, a.Max)
				return jsonResult(map[string]any{"hypotheses": hs, "count": len(hs), "endpoints_checked": len(a.Endpoints)})
			}),
	}
}

func (s *Server) jsReconEndpoints(rec *jsReconRecord) []string {
	var rep jsrecon.Report
	if b, err := os.ReadFile(filepath.Join(s.jsReconRoot(), rec.ID, "report.json")); err == nil {
		_ = json.Unmarshal(b, &rep)
	}
	out := make([]string, 0, len(rep.Endpoints))
	for _, e := range rep.Endpoints {
		out = append(out, e.Value)
	}
	return out
}

func (s *Server) zeroDayToolResult(id, repo, ref string) map[string]any {
	return map[string]any{
		"hunt_id":   id,
		"repo_url":  repo,
		"ref":       ref,
		"local_dir": filepath.Join(s.m.dir, zeroDayDirName, id),
		"status":    "started in the background: clone → review → local build → local PoC; follow it on the 0-day hunt page",
	}
}

func (s *Server) jsReconToolSummary(rec *jsReconRecord) map[string]any {
	dir := filepath.Join(s.jsReconRoot(), rec.ID)
	var rep jsrecon.Report
	if b, err := os.ReadFile(filepath.Join(dir, "report.json")); err == nil {
		_ = json.Unmarshal(b, &rep)
	}
	var api, other []string
	for _, e := range rep.Endpoints {
		if e.API {
			api = append(api, e.Value)
		} else {
			other = append(other, e.Value)
		}
	}
	all := append(api, other...)
	endpoints := all
	if len(endpoints) > jsReconToolMaxEndpoints {
		endpoints = endpoints[:jsReconToolMaxEndpoints]
	}
	secrets := rep.Secrets
	if len(secrets) > jsReconToolMaxSecrets {
		secrets = secrets[:jsReconToolMaxSecrets]
	}
	sourceFiles := 0
	for _, f := range rep.Files {
		sourceFiles += f.Sources
	}
	return map[string]any{
		"recon_id":          rec.ID,
		"target":            rec.Target,
		"final_url":         rep.FinalURL,
		"dir":               dir,
		"paths":             map[string]string{"scripts": filepath.Join(dir, "js"), "recovered_sources": filepath.Join(dir, "sources"), "source_maps": filepath.Join(dir, "maps"), "endpoints": filepath.Join(dir, "endpoints.txt"), "report": filepath.Join(dir, "report.json")},
		"scripts":           len(rep.Files),
		"recovered_sources": sourceFiles,
		"endpoints_total":   len(rep.Endpoints),
		"endpoints":         endpoints,
		"domains":           rep.Domains,
		"secrets_masked":    secrets,
		"libraries":         rec.Libraries,
		"hypotheses":        scout.Generate(all, 25),
		"errors":            rep.Errors,
		"next":              "Libraries with repo_url+ref can go to start_framework_zeroday_hunt (pass recon_id). Full values of masked secrets are in the saved files.",
	}
}
