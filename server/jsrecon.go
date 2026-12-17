package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/jsrecon"
	"github.com/cskwork/scopeweaver/locale"
	"github.com/cskwork/scopeweaver/report"
)

// JS recon: crawl a target's JavaScript and source maps, extract endpoints,
// domains and secrets for hunting, and fingerprint the third-party libraries
// it ships. Each library can be turned into a 0-day hunt (clone that exact
// version, review, build and PoC locally) either automatically or by hand.
//
// Everything lives under <workDir>/jsrecon/<id>/:
//
//	recon.json   manifest polled by the UI
//	report.json  full crawl result
//	index.html   the fetched page
//	js/          fetched scripts
//	maps/        source maps
//	sources/     original files recovered from source maps

const (
	jsReconDirName   = "jsrecon"
	jsReconTimeout   = 20 * time.Minute
	jsReconAutoHunts = 5 // cap on hunts started automatically per recon
)

const (
	reconRunning = "running"
	reconDone    = "done"
	reconFailed  = "failed"
)

type jsReconHunt struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	RepoURL string `json:"repo_url"`
	Ref     string `json:"ref,omitempty"`
	HuntID  string `json:"hunt_id,omitempty"`
	Error   string `json:"error,omitempty"`
	Auto    bool   `json:"auto"`
}

type jsReconRecord struct {
	ID             string            `json:"id"`
	Target         string            `json:"target"`
	Mode           string            `json:"mode"` // auto | manual
	Platform       string            `json:"platform"`
	Notes          string            `json:"notes,omitempty"`
	MaxScripts     int               `json:"max_scripts"`
	Status         string            `json:"status"`
	Error          string            `json:"error,omitempty"`
	Dir            string            `json:"dir"`
	Files          int               `json:"files"`
	Endpoints      int               `json:"endpoints"`
	Secrets        int               `json:"secrets"`
	Libraries      []jsrecon.Library `json:"libraries"`
	Hunts          []jsReconHunt     `json:"hunts"`
	AnalysisTaskID string            `json:"analysis_task_id,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	Language       locale.Lang       `json:"language,omitempty"`
}

var (
	jsReconIDRe = regexp.MustCompile(`^js-[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$`)
	jsReconMu   sync.Mutex
)

func (s *Server) jsReconRoot() string { return filepath.Join(s.m.dir, jsReconDirName) }

func (s *Server) saveJSRecon(r *jsReconRecord) error {
	jsReconMu.Lock()
	defer jsReconMu.Unlock()
	r.UpdatedAt = time.Now().UTC()
	dir := filepath.Join(s.jsReconRoot(), r.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "recon.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "recon.json"))
}

func (s *Server) loadJSRecon(id string) (*jsReconRecord, error) {
	if !jsReconIDRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	jsReconMu.Lock()
	defer jsReconMu.Unlock()
	b, err := os.ReadFile(filepath.Join(s.jsReconRoot(), id, "recon.json"))
	if err != nil {
		return nil, err
	}
	var r jsReconRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Server) jsReconList(w http.ResponseWriter, _ *http.Request) {
	entries, err := os.ReadDir(s.jsReconRoot())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, 500, err)
		return
	}
	out := []*jsReconRecord{}
	for _, e := range entries {
		if e.IsDir() {
			if r, err := s.loadJSRecon(e.Name()); err == nil {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	writeJSON(w, 200, map[string]any{"recons": out})
}

func (s *Server) jsReconGet(w http.ResponseWriter, r *http.Request) {
	rec, err := s.loadJSRecon(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Recon not found")
		return
	}
	var rep json.RawMessage
	if b, err := os.ReadFile(filepath.Join(s.jsReconRoot(), rec.ID, "report.json")); err == nil {
		rep = b
	}
	writeJSON(w, 200, map[string]any{"recon": rec, "report": rep})
}

type jsReconCreateReq struct {
	URL        string `json:"url"`
	Mode       string `json:"mode"`
	MaxScripts int    `json:"max_scripts"`
	Platform   string `json:"platform"`
	Cookie     string `json:"cookie"`
	Notes      string `json:"notes"`
}

func (s *Server) jsReconCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req jsReconCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "Invalid request body: "+err.Error())
		return
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "Target must be an http(s) URL")
		return
	}
	mode := strings.ToLower(req.Mode)
	if mode != "auto" {
		mode = "manual"
	}
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if platform == "" {
		platform = string(report.StyleGitHub)
	}
	if _, ok := report.ParsePlatformStyle(platform); !ok {
		writeError(w, 400, locale.Errorf("Invalid report platform: %s", platform))
		return
	}
	if req.MaxScripts <= 0 || req.MaxScripts > 300 {
		req.MaxScripts = 80
	}
	now := time.Now().UTC()
	var b [3]byte
	_, _ = rand.Read(b[:])
	rec := &jsReconRecord{
		ID: "js-" + now.Format("20060102-150405") + "-" + hex.EncodeToString(b[:]), Target: u.String(),
		Mode: mode, Platform: platform, Notes: truncateRunes(strings.TrimSpace(req.Notes), 4000),
		MaxScripts: req.MaxScripts, Status: reconRunning, CreatedAt: now, Language: locale.FromRequest(r),
		Libraries: []jsrecon.Library{}, Hunts: []jsReconHunt{},
	}
	rec.Dir = jsReconDirName + "/" + rec.ID
	if err := s.saveJSRecon(rec); err != nil {
		writeError(w, 500, err)
		return
	}
	cookie := strings.TrimSpace(req.Cookie) // used for this crawl only, never stored
	if !s.startBackgroundWork(func() { s.runJSRecon(rec, cookie) }) {
		rec.Status, rec.Error = reconFailed, "server shutting down"
		_ = s.saveJSRecon(rec)
		writeErr(w, 503, "The server is shutting down")
		return
	}
	writeJSON(w, 202, rec)
}

func (s *Server) runJSRecon(rec *jsReconRecord, cookie string) {
	dir := filepath.Join(s.jsReconRoot(), rec.ID)
	ctx, cancel := context.WithTimeout(s.ctx, jsReconTimeout)
	defer cancel()
	rep, err := jsrecon.Crawl(ctx, rec.Target, dir, jsrecon.Options{MaxScripts: rec.MaxScripts, Cookie: cookie})
	if err != nil {
		rec.Status, rec.Error = reconFailed, err.Error()
		_ = s.saveJSRecon(rec)
		log.Printf("[jsrecon] %s failed: %v", rec.ID, err)
		return
	}
	rep.Libraries = jsrecon.Resolve(ctx, nil, rep.Libraries)
	if b, err := json.MarshalIndent(rep, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
	}
	_ = os.WriteFile(filepath.Join(dir, "endpoints.txt"), []byte(endpointList(rep)), 0o644)
	rec.Files, rec.Endpoints, rec.Secrets = len(rep.Files), len(rep.Endpoints), len(rep.Secrets)
	rec.Libraries = rep.Libraries
	rec.Status = reconDone
	_ = s.saveJSRecon(rec)
	log.Printf("[jsrecon] %s done: %d files, %d endpoints, %d libraries", rec.ID, rec.Files, rec.Endpoints, len(rec.Libraries))

	if rec.Mode != "auto" {
		return
	}
	// Auto mode: hunt the client-side code with agents and open a 0-day hunt for
	// every library whose repository and exact version tag were resolved.
	if _, err := s.startJSAnalysisTask(rec, rep); err != nil {
		log.Printf("[jsrecon] %s analysis task: %v", rec.ID, err)
	}
	started := 0
	for _, l := range rec.Libraries {
		if started >= jsReconAutoHunts {
			break
		}
		if !l.Resolved || l.Ref == "" {
			continue
		}
		started++
		s.recordJSHunt(rec, l.Package, l.Name, l.RepoURL, l.Ref, l.Version, true)
	}
	_ = s.saveJSRecon(rec)
}

func endpointList(rep *jsrecon.Report) string {
	var b strings.Builder
	for _, e := range rep.Endpoints {
		b.WriteString(e.Value)
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *Server) recordJSHunt(rec *jsReconRecord, pkg, name, repoURL, ref, version string, auto bool) jsReconHunt {
	notes := fmt.Sprintf("Third-party library detected on %s by JS recon (%s): %s", rec.Target, rec.ID, name)
	if version != "" {
		notes += " version " + version
	}
	notes += ".\nBuild and run this exact version locally, together with a minimal harness that uses the library the way the target does (see " +
		filepath.Join(s.jsReconRoot(), rec.ID) + "/sources and js/ for how it is called). Prioritise bugs reachable from that usage, and prove each one with a local PoC against the harness only."
	if rec.Notes != "" {
		notes += "\n" + rec.Notes
	}
	hn := jsReconHunt{Package: pkg, Name: name, RepoURL: repoURL, Ref: ref, Auto: auto}
	h, err := s.startGitHubZeroDay(name+libVersionSuffix(version), repoURL, ref, rec.Platform, notes, rec.Language)
	if err != nil {
		hn.Error = err.Error()
	} else {
		hn.HuntID = h.ID
	}
	rec.Hunts = append(rec.Hunts, hn)
	return hn
}

func libVersionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return " " + v
}

type jsReconHuntReq struct {
	Items []struct {
		Package string `json:"package"`
		Name    string `json:"name"`
		RepoURL string `json:"repo_url"`
		Ref     string `json:"ref"`
		Version string `json:"version"`
	} `json:"items"`
	Platform string `json:"platform"`
}

// jsReconHunts starts 0-day hunts for the libraries the user picked (manual
// mode, or extra hunts after an auto run). Repo and ref may be edited.
func (s *Server) jsReconHunts(w http.ResponseWriter, r *http.Request) {
	rec, err := s.loadJSRecon(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Recon not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req jsReconHuntReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "Invalid request body: "+err.Error())
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 20 {
		writeErr(w, 400, "Pick between 1 and 20 libraries")
		return
	}
	if p := strings.ToLower(strings.TrimSpace(req.Platform)); p != "" {
		if _, ok := report.ParsePlatformStyle(p); !ok {
			writeError(w, 400, locale.Errorf("Invalid report platform: %s", p))
			return
		}
		rec.Platform = p
	}
	out := []jsReconHunt{}
	for _, it := range req.Items {
		name := strings.TrimSpace(it.Name)
		if name == "" {
			name = it.Package
		}
		out = append(out, s.recordJSHunt(rec, it.Package, truncateRunes(name, 80), strings.TrimSpace(it.RepoURL), strings.TrimSpace(it.Ref), strings.TrimSpace(it.Version), false))
	}
	if err := s.saveJSRecon(rec); err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"hunts": out, "recon": rec})
}

// jsReconAnalyze starts an agent task that hunts with the crawled JavaScript.
func (s *Server) jsReconAnalyze(w http.ResponseWriter, r *http.Request) {
	rec, err := s.loadJSRecon(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Recon not found")
		return
	}
	if rec.Status != reconDone {
		writeErr(w, 409, "The crawl has not finished")
		return
	}
	var rep jsrecon.Report
	if b, err := os.ReadFile(filepath.Join(s.jsReconRoot(), rec.ID, "report.json")); err == nil {
		_ = json.Unmarshal(b, &rep)
	}
	id, err := s.startJSAnalysisTask(rec, &rep)
	if err != nil {
		writeError(w, 500, err)
		return
	}
	_ = s.saveJSRecon(rec)
	writeJSON(w, 200, map[string]any{"task_id": id, "recon": rec})
}

func (s *Server) startJSAnalysisTask(rec *jsReconRecord, rep *jsrecon.Report) (string, error) {
	dir := filepath.Join(s.jsReconRoot(), rec.ID)
	u, _ := url.Parse(rec.Target)
	host := ""
	if u != nil {
		host = u.Hostname()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# JS hunting: %s\n\n", rec.Target)
	b.WriteString("Hunt for vulnerabilities using the target's client-side JavaScript that was crawled for you, then verify each lead against the live target.\n\n")
	fmt.Fprintf(&b, "## Material (absolute paths)\n\n- %s/js — fetched scripts\n- %s/sources — original source recovered from source maps\n- %s/maps — source maps\n- %s/endpoints.txt — %d endpoints extracted\n- %s/report.json — full crawl result (endpoints, domains, masked secrets, libraries)\n\n", dir, dir, dir, dir, len(rep.Endpoints), dir)
	if len(rep.Secrets) > 0 {
		b.WriteString("## Possible secrets (masked; the full value is in the files)\n\n")
		for i, sct := range rep.Secrets {
			if i >= 30 {
				break
			}
			fmt.Fprintf(&b, "- %s %s in %s\n", sct.Kind, sct.Masked, sct.File)
		}
		b.WriteString("\n")
	}
	if len(rep.Libraries) > 0 {
		b.WriteString("## Third-party libraries\n\n")
		for _, l := range rep.Libraries {
			fmt.Fprintf(&b, "- %s %s\n", l.Name, l.Version)
		}
		b.WriteString("\n")
	}
	if rec.Notes != "" {
		fmt.Fprintf(&b, "## Focus from the requester\n\n%s\n\n", rec.Notes)
	}
	b.WriteString(`## Method

1. Read the recovered sources first (they are the readable code), then the bundles. Use the cain-web-webpack-js-analysis, hunt-dom, hunt-spa-api, hunt-shadow-api, hunt-source-leak and hunt-nextjs skills where they apply.
2. Map hidden and undocumented API routes, parameters, roles and feature flags; look for admin/internal routes the UI does not link to.
3. Client-side bugs: DOM XSS sinks (innerHTML, dangerouslySetInnerHTML, v-html, eval, location assignments), postMessage handlers without origin checks, open redirects, prototype pollution, insecure storage of tokens.
4. Secrets: check whether each key is live and what it grants, with the least intrusive read-only call. Report scope, not the full value.
5. Verify leads against the target (authz/IDOR on discovered endpoints, unauthenticated access, mass assignment). Report only confirmed issues with report_finding.
6. Known-vulnerable library versions: check public advisories for the versions above and confirm reachability before reporting.
`)
	desc := "JS hunting: " + rec.Target
	coverage := false
	t, err := s.m.CreateTaskWithOptions(desc, b.String(), db.TaskCreateOptions{
		Language: rec.Language, Name: truncateRunes("JS: "+rec.Target, 120), CoverageEnabled: &coverage,
	})
	if err != nil {
		return "", err
	}
	if host != "" {
		if _, err := t.Store.AddConstraint("allow", "Test only "+host+" and its subdomains, the target of this recon.", "human"); err != nil {
			log.Printf("[jsrecon] %s: constraint: %v", rec.ID, err)
		}
	}
	if _, err := t.Store.AddConstraint("deny", "Never exfiltrate or reuse secrets beyond a minimal read-only check that shows impact; never test third-party hosts that only appear in the JavaScript.", "human"); err != nil {
		log.Printf("[jsrecon] %s: constraint: %v", rec.ID, err)
	}
	rec.AnalysisTaskID = t.ID
	s.launchTask(t, desc+" "+b.String(), true)
	return t.ID, nil
}
