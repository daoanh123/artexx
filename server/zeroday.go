package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/locale"
	"github.com/cskwork/scopeweaver/report"
)

// 0-day hunt: a guided task that (1) gets the code of an application, either by
// cloning a public GitHub repository or by unpacking/decompiling an uploaded
// build, (2) has the agents review the source, (3) prove each suspected bug with
// a PoC against a copy of the application running locally, and (4) write the
// result up in a bug bounty / advisory layout.
//
// Everything lives under <workDir>/zeroday/<hunt id>/:
//
//	hunt.json      manifest polled by the UI
//	input/         the uploaded file, unchanged
//	source/        git checkout or unpacked archive
//	decompiled/    decompiler output (jadx / ilspycmd) when the tool is installed
//	poc/           PoCs written by the agents
//	report/        reports written by the agents
//	BRIEF.md       what was prepared, handed to the agents

const (
	zeroDayDirName      = "zeroday"
	zeroDayCloneTimeout = 15 * time.Minute
	zeroDayToolTimeout  = 30 * time.Minute
	// Unpacking caps: a hostile archive must not fill the disk or the inode table.
	zeroDayMaxUnpacked = 4 << 30 // 4 GiB
	zeroDayMaxEntries  = 200000
)

// Hunt lifecycle as stored in hunt.json. The UI localizes these codes.
const (
	huntPreparing = "preparing" // fetching / unpacking / decompiling
	huntRunning   = "running"   // task created and launched
	huntFailed    = "failed"    // preparation failed; no task
)

type zeroDayStep struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`   // clone | save | unpack | decompile | brief | task | error
	Detail string    `json:"detail"` // raw tool/command detail, never translated
	OK     bool      `json:"ok"`
}

type zeroDaySource struct {
	Kind     string `json:"kind"` // github | upload
	RepoURL  string `json:"repo_url,omitempty"`
	Ref      string `json:"ref,omitempty"`
	PatchRef string `json:"patch_ref,omitempty"` // fixed tag/branch/commit: 1-day patch diff → variant hunting
	FileName string `json:"file_name,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type zeroDayHunt struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Source        zeroDaySource `json:"source"`
	Platform      string        `json:"platform"`
	Notes         string        `json:"notes,omitempty"`
	Status        string        `json:"status"`
	Error         string        `json:"error,omitempty"`
	ArtifactKind  string        `json:"artifact_kind,omitempty"`
	Steps         []zeroDayStep `json:"steps"`
	TaskID        string        `json:"task_id,omitempty"`
	Dir           string        `json:"dir"` // workspace-relative, for the Workspace page
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
	LLMProfileIDs []int64       `json:"llm_profile_ids,omitempty"`
	Timeout       int           `json:"timeout_seconds,omitempty"`
	Language      locale.Lang   `json:"language,omitempty"`
}

var (
	zeroDayIDRe      = regexp.MustCompile(`^zd-[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$`)
	zeroDayGitNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	zeroDayRefRe     = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
	zeroDayMu        sync.Mutex // serializes hunt.json writes and reads
)

func (s *Server) zeroDayRoot() string { return filepath.Join(s.m.dir, zeroDayDirName) }

func newZeroDayID(now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return "zd-" + now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// parseGitHubRepo accepts https://github.com/o/r(.git)(/tree/<ref>), github.com/o/r or o/r
// and returns the canonical clone URL plus a ref taken from a /tree/ path.
func parseGitHubRepo(raw string) (cloneURL, owner, repo, ref string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", "", false
	}
	if !strings.Contains(raw, "://") {
		if strings.HasPrefix(strings.ToLower(raw), "github.com/") {
			raw = "https://" + raw
		} else {
			raw = "https://github.com/" + strings.TrimPrefix(raw, "/")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return "", "", "", "", false
	}
	if h := strings.ToLower(u.Hostname()); h != "github.com" && h != "www.github.com" {
		return "", "", "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", "", false
	}
	owner, repo = parts[0], strings.TrimSuffix(parts[1], ".git")
	if !zeroDayGitNameRe.MatchString(owner) || !zeroDayGitNameRe.MatchString(repo) || repo == "." || repo == ".." {
		return "", "", "", "", false
	}
	if len(parts) >= 4 && parts[2] == "tree" {
		ref = strings.Join(parts[3:], "/")
	} else if len(parts) > 2 {
		return "", "", "", "", false
	}
	return "https://github.com/" + owner + "/" + repo + ".git", owner, repo, ref, true
}

func validGitRef(ref string) bool {
	return ref == "" || (zeroDayRefRe.MatchString(ref) && !strings.HasPrefix(ref, "-") &&
		!strings.Contains(ref, "..") && !strings.HasSuffix(ref, ".lock") && !strings.HasSuffix(ref, "/"))
}

// --- manifest storage -------------------------------------------------------

func (s *Server) saveZeroDayHunt(h *zeroDayHunt) error {
	zeroDayMu.Lock()
	defer zeroDayMu.Unlock()
	h.UpdatedAt = time.Now().UTC()
	dir := filepath.Join(s.zeroDayRoot(), h.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "hunt.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "hunt.json"))
}

func (s *Server) loadZeroDayHunt(id string) (*zeroDayHunt, error) {
	if !zeroDayIDRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	zeroDayMu.Lock()
	defer zeroDayMu.Unlock()
	b, err := os.ReadFile(filepath.Join(s.zeroDayRoot(), id, "hunt.json"))
	if err != nil {
		return nil, err
	}
	var h zeroDayHunt
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Server) listZeroDayHunts() ([]*zeroDayHunt, error) {
	entries, err := os.ReadDir(s.zeroDayRoot())
	if errors.Is(err, os.ErrNotExist) {
		return []*zeroDayHunt{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]*zeroDayHunt, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if h, err := s.loadZeroDayHunt(e.Name()); err == nil {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (h *zeroDayHunt) step(kind, detail string, ok bool) {
	h.Steps = append(h.Steps, zeroDayStep{At: time.Now().UTC(), Kind: kind, Detail: truncateRunes(detail, 4000), OK: ok})
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// --- HTTP -------------------------------------------------------------------

// GET /api/zeroday/hunts
func (s *Server) zeroDayList(w http.ResponseWriter, _ *http.Request) {
	hunts, err := s.listZeroDayHunts()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"hunts": hunts, "platforms": report.PlatformStyleIDs()})
}

// GET /api/zeroday/hunts/{id}
func (s *Server) zeroDayGet(w http.ResponseWriter, r *http.Request) {
	h, err := s.loadZeroDayHunt(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "0-day hunt not found")
		return
	}
	writeJSON(w, 200, h)
}

// POST /api/zeroday/hunts (multipart/form-data)
//
//	source=github  repo_url, ref (optional branch/tag)
//	source=upload  file (APK/JAR/DEX/.NET/zip/tar/… or any binary)
//	name, platform (report layout id), notes, llm_profile_ids (comma list), timeout_seconds
//
// Responds 202 with the manifest; preparation and task launch continue in the
// background and are visible through GET /api/zeroday/hunts.
func (s *Server) zeroDayCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, 400, locale.Errorf("Could not parse upload or upload exceeds size limit: %w", err))
		return
	}
	defer r.MultipartForm.RemoveAll()
	form := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }

	platform := strings.ToLower(form("platform"))
	if platform == "" {
		platform = string(report.StyleGitHub)
	}
	if _, ok := report.ParsePlatformStyle(platform); !ok {
		writeError(w, 400, locale.Errorf("Invalid report platform: %s", platform))
		return
	}
	var profiles []int64
	for _, part := range strings.Split(form("llm_profile_ids"), ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			writeError(w, 400, locale.Errorf("Invalid LLM profile list: %s", form("llm_profile_ids")))
			return
		}
		profiles = append(profiles, id)
	}
	if err := s.validateTaskProfileIDs(profiles); err != nil {
		writeError(w, 400, err)
		return
	}
	timeout, _ := strconv.Atoi(form("timeout_seconds"))
	if timeout < 0 {
		timeout = 0
	}

	now := time.Now().UTC()
	h := &zeroDayHunt{
		ID: newZeroDayID(now), Name: truncateRunes(form("name"), 120), Platform: platform,
		Notes: truncateRunes(form("notes"), 8000), Status: huntPreparing, CreatedAt: now,
		LLMProfileIDs: profiles, Timeout: timeout, Language: locale.FromRequest(r), Steps: []zeroDayStep{},
	}
	h.Dir = zeroDayDirName + "/" + h.ID
	huntDir := filepath.Join(s.zeroDayRoot(), h.ID)

	switch form("source") {
	case "github":
		cloneURL, owner, repo, ref, ok := parseGitHubRepo(form("repo_url"))
		if !ok {
			writeErr(w, 400, "Repository must be a GitHub repository such as https://github.com/owner/repo")
			return
		}
		if explicit := form("ref"); explicit != "" {
			ref = explicit
		}
		if !validGitRef(ref) {
			writeErr(w, 400, "Invalid branch or tag")
			return
		}
		patchRef := form("patch_ref")
		if patchRef != "" && !validGitRef(patchRef) {
			writeErr(w, 400, "Invalid branch or tag")
			return
		}
		h.Source = zeroDaySource{Kind: "github", RepoURL: strings.TrimSuffix(cloneURL, ".git"), Ref: ref, PatchRef: patchRef}
		if h.Name == "" {
			h.Name = owner + "/" + repo
		}
		if err := s.saveZeroDayHunt(h); err != nil {
			writeError(w, 500, err)
			return
		}
	case "upload":
		files := r.MultipartForm.File["file"]
		if len(files) == 0 {
			writeErr(w, 400, "Missing upload file (form field file)")
			return
		}
		hdr := files[0]
		name := filepath.Base(hdr.Filename)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			name = "upload.bin"
		}
		h.Source = zeroDaySource{Kind: "upload", FileName: name, FileSize: hdr.Size}
		if h.Name == "" {
			h.Name = name
		}
		if err := os.MkdirAll(filepath.Join(huntDir, "input"), 0o755); err != nil {
			writeError(w, 500, err)
			return
		}
		if err := saveUpload(hdr, filepath.Join(huntDir, "input", name)); err != nil {
			writeError(w, 500, locale.Errorf("Save failed: %w", err))
			return
		}
		h.step("save", "input/"+name, true)
		if err := s.saveZeroDayHunt(h); err != nil {
			writeError(w, 500, err)
			return
		}
	default:
		writeErr(w, 400, "Choose a source: a GitHub repository or an uploaded file")
		return
	}

	if !s.startBackgroundWork(func() { s.runZeroDayHunt(h) }) {
		h.Status, h.Error = huntFailed, "server shutting down"
		_ = s.saveZeroDayHunt(h)
		writeErr(w, 503, "The server is shutting down")
		return
	}
	writeJSON(w, 202, h)
}

// --- preparation ------------------------------------------------------------

func (s *Server) runZeroDayHunt(h *zeroDayHunt) {
	huntDir := filepath.Join(s.zeroDayRoot(), h.ID)
	fail := func(err error) {
		h.Status, h.Error = huntFailed, err.Error()
		h.step("error", err.Error(), false)
		_ = s.saveZeroDayHunt(h)
		log.Printf("[zeroday] hunt %s failed: %v", h.ID, err)
	}
	for _, sub := range []string{"source", "decompiled", "poc", "report"} {
		if err := os.MkdirAll(filepath.Join(huntDir, sub), 0o755); err != nil {
			fail(err)
			return
		}
	}

	switch h.Source.Kind {
	case "github":
		out, err := cloneGitHub(s.ctx, h.Source.RepoURL+".git", h.Source.Ref, filepath.Join(huntDir, "source"))
		if err != nil {
			fail(fmt.Errorf("git clone %s: %w\n%s", h.Source.RepoURL, err, out))
			return
		}
		h.step("clone", strings.TrimSpace(h.Source.RepoURL+" "+h.Source.Ref), true)
		h.ArtifactKind = "source"
		if h.Source.PatchRef != "" {
			h.Steps = append(h.Steps, preparePatchDiff(s.ctx, h, huntDir)...)
		}
	case "upload":
		in := filepath.Join(huntDir, "input", h.Source.FileName)
		kind, err := detectArtifact(in)
		if err != nil {
			fail(err)
			return
		}
		h.ArtifactKind = kind
		_ = s.saveZeroDayHunt(h)
		for _, st := range prepareArtifact(s.ctx, kind, in, huntDir) {
			h.Steps = append(h.Steps, st)
		}
	}
	_ = s.saveZeroDayHunt(h)

	brief := zeroDayBrief(h, huntDir)
	if err := os.WriteFile(filepath.Join(huntDir, "BRIEF.md"), []byte(brief), 0o644); err != nil {
		fail(err)
		return
	}
	h.step("brief", "BRIEF.md", true)

	if s.ctx.Err() != nil {
		fail(s.ctx.Err())
		return
	}
	coverage := false
	t, err := s.m.CreateTaskWithOptions(zeroDayDescription(h), brief, db.TaskCreateOptions{
		Language: h.Language, Name: truncateRunes("0-day: "+h.Name, 120),
		LLMProfileIDs: h.LLMProfileIDs, TimeoutSeconds: h.Timeout, CoverageEnabled: &coverage,
	})
	if err != nil {
		fail(err)
		return
	}
	for _, c := range zeroDayConstraints(huntDir) {
		if _, err := t.Store.AddConstraint(c[0], c[1], "human"); err != nil {
			log.Printf("[zeroday] hunt %s: constraint not added: %v", h.ID, err)
		}
	}
	h.TaskID, h.Status = t.ID, huntRunning
	h.step("task", t.ID, true)
	if err := s.saveZeroDayHunt(h); err != nil {
		log.Printf("[zeroday] hunt %s: manifest: %v", h.ID, err)
	}
	log.Printf("[zeroday] hunt %s started task #%s", h.ID, t.ID)
	s.launchTask(t, zeroDayDescription(h)+" "+brief, true)
}

func cloneGitHub(parent context.Context, cloneURL, ref, dest string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, zeroDayCloneTimeout)
	defer cancel()
	args := []string{
		"-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
		"-c", "credential.helper=", "-c", "core.symlinks=false",
		"clone", "--depth", "1", "--no-recurse-submodules", "--single-branch",
	}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", cloneURL, dest)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true", "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1")
	out, err := cmd.CombinedOutput()
	return truncateRunes(string(out), 4000), err
}

// detectArtifact classifies an upload by extension and magic bytes.
func detectArtifact(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	return classifyArtifact(filepath.Base(path), head), nil
}

// classifyArtifact returns one of: android, java, ios, dex, dotnet-or-pe, elf, macho,
// wasm, pyc, asar, zip, tar, tar.gz, unknown.
func classifyArtifact(name string, head []byte) string {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	isZip := bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06"))
	switch {
	case isZip && (ext == ".apk" || ext == ".aab" || ext == ".xapk" || ext == ".apks" || ext == ".apkm"):
		return "android"
	case isZip && (ext == ".jar" || ext == ".war" || ext == ".ear" || ext == ".aar"):
		return "java"
	case isZip && ext == ".ipa":
		return "ios"
	case isZip:
		return "zip"
	case bytes.HasPrefix(head, []byte("dex\n")):
		return "dex"
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		if strings.HasSuffix(lower, ".tar.gz") || ext == ".tgz" {
			return "tar.gz"
		}
		return "gzip"
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar"
	case bytes.HasPrefix(head, []byte("MZ")):
		return "pe"
	case bytes.HasPrefix(head, []byte("\x7fELF")):
		return "elf"
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) || bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(head[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) || bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(head[:4], []byte{0xca, 0xfe, 0xba, 0xbe})):
		if ext == ".class" {
			return "java"
		}
		return "macho"
	case bytes.HasPrefix(head, []byte("\x00asm")):
		return "wasm"
	case ext == ".pyc":
		return "pyc"
	case ext == ".asar":
		return "asar"
	}
	return "unknown"
}

// prepareArtifact unpacks archives and runs the decompilers that are installed.
// Missing tools are not errors: the brief tells the agents what is left to do.
func prepareArtifact(ctx context.Context, kind, in, huntDir string) []zeroDayStep {
	var steps []zeroDayStep
	add := func(k, d string, ok bool) {
		steps = append(steps, zeroDayStep{At: time.Now().UTC(), Kind: k, Detail: truncateRunes(d, 4000), OK: ok})
	}
	src := filepath.Join(huntDir, "source")
	dec := filepath.Join(huntDir, "decompiled")
	unpack := func(fn func(string, string) error, label string) {
		if err := fn(in, src); err != nil {
			add("unpack", label+": "+err.Error(), false)
			return
		}
		add("unpack", label+" → source/", true)
	}
	runTool := func(label, tool string, args ...string) {
		bin, err := exec.LookPath(tool)
		if err != nil {
			add("decompile", label+": "+tool+" not installed on the server; left for the agents", false)
			return
		}
		tctx, cancel := context.WithTimeout(ctx, zeroDayToolTimeout)
		defer cancel()
		out, err := exec.CommandContext(tctx, bin, args...).CombinedOutput()
		if err != nil {
			add("decompile", fmt.Sprintf("%s: %s failed: %v\n%s", label, tool, err, truncateRunes(string(out), 2000)), false)
			return
		}
		add("decompile", label+": "+tool+" → decompiled/", true)
	}
	switch kind {
	case "zip":
		unpack(unzipSafe, "zip")
	case "tar":
		unpack(func(a, b string) error { return untarSafe(a, b, false) }, "tar")
	case "tar.gz":
		unpack(func(a, b string) error { return untarSafe(a, b, true) }, "tar.gz")
	case "android":
		unpack(unzipSafe, "apk (raw entries)")
		runTool("android", "jadx", "--deobf", "--show-bad-code", "-d", filepath.Join(dec, "jadx"), in)
		if _, err := exec.LookPath("apktool"); err == nil {
			runTool("android resources", "apktool", "d", "-f", "-o", filepath.Join(dec, "apktool"), in)
		}
	case "java", "dex":
		if kind == "java" && strings.HasSuffix(strings.ToLower(in), "ar") {
			unpack(unzipSafe, "archive (raw entries)")
		}
		runTool(kind, "jadx", "--show-bad-code", "-d", filepath.Join(dec, "jadx"), in)
	case "ios":
		unpack(unzipSafe, "ipa")
		add("decompile", "ios: native code; use the app-reverse-engineering / binary-mobile-reversing skills (class-dump, radare2, Ghidra) on Payload/*.app", false)
	case "pe":
		runTool(".NET (if managed)", "ilspycmd", "-p", "-o", filepath.Join(dec, "ilspy"), in)
	default:
		add("decompile", kind+": no automatic decompiler; the agents continue with the app-reverse-engineering skill", false)
	}
	return steps
}

// zipLimiter enforces the unpack caps across all entries.
type zipLimiter struct {
	total   int64
	entries int
}

func (l *zipLimiter) add(n int64) error {
	l.total += n
	l.entries++
	if l.total > zeroDayMaxUnpacked || l.entries > zeroDayMaxEntries {
		return errors.New("archive exceeds unpack limits")
	}
	return nil
}

// safeJoin joins an archive entry name under root, rejecting escapes.
func safeJoin(root, name string) (string, bool) {
	name = strings.ReplaceAll(name, `\`, "/")
	clean := filepath.Clean("/" + name)
	if clean == "/" {
		return "", false
	}
	p := filepath.Join(root, clean)
	rootClean := filepath.Clean(root)
	if !strings.HasPrefix(p, rootClean+string(os.PathSeparator)) {
		return "", false
	}
	return p, true
}

func writeLimited(dest string, r io.Reader, lim *zipLimiter, remaining int64) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, remaining+1))
	cerr := out.Close()
	if err != nil {
		return err
	}
	if n > remaining {
		return errors.New("archive exceeds unpack limits")
	}
	if err := lim.add(n); err != nil {
		return err
	}
	return cerr
}

func unzipSafe(archive, root string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()
	lim := &zipLimiter{}
	for _, f := range zr.File {
		dest, ok := safeJoin(root, f.Name)
		if !ok {
			continue
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 || (!mode.IsRegular() && !mode.IsDir()) {
			continue // never materialize links or devices from an untrusted archive
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeLimited(dest, rc, lim, zeroDayMaxUnpacked-lim.total)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func untarSafe(archive, root string, gz bool) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if gz {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	tr := tar.NewReader(r)
	lim := &zipLimiter{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		dest, ok := safeJoin(root, hdr.Name)
		if !ok {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := writeLimited(dest, tr, lim, zeroDayMaxUnpacked-lim.total); err != nil {
				return err
			}
		default:
			// links, devices, fifos: skipped
		}
	}
}

// --- agent instructions -------------------------------------------------------

func zeroDayDescription(h *zeroDayHunt) string {
	src := h.Source.RepoURL
	if h.Source.Kind == "upload" {
		src = h.Source.FileName + " (" + h.ArtifactKind + ")"
	}
	return "0-day hunt: " + h.Name + " — source review and local PoC of " + src
}

func zeroDayConstraints(huntDir string) [][2]string {
	return [][2]string{
		{"allow", "Read, build and run the code under " + huntDir + "; write PoCs to " + huntDir + "/poc and reports to " + huntDir + "/report."},
		{"allow", "Fetch build dependencies and public advisories (package registries, NVD/OSV, the project's own repository and issue tracker) to build the target and check that a bug is not already known."},
		{"deny", "Never send PoC or exploit traffic to any online, production or third-party system. Run the target only locally (localhost, Docker, emulator) from the files under " + huntDir + "."},
		{"deny", "Do not publish, file or disclose anything (GitHub issues, advisories, bug bounty submissions, e-mail). Reports are drafts in " + huntDir + "/report for a human to send."},
	}
}

// zeroDayBrief is both BRIEF.md and the task objective.
func zeroDayBrief(h *zeroDayHunt, huntDir string) string {
	var b strings.Builder
	style, _ := report.ParsePlatformStyle(h.Platform)
	fmt.Fprintf(&b, "# 0-day hunt: %s\n\n", h.Name)
	fmt.Fprintf(&b, "Find previously unknown, exploitable vulnerabilities in this target by reviewing its code, prove each one with a PoC against a copy running locally, and write a disclosure-ready report.\n\n")
	b.WriteString("## Target\n\n")
	switch h.Source.Kind {
	case "github":
		ref := h.Source.Ref
		if ref == "" {
			ref = "default branch"
		}
		fmt.Fprintf(&b, "- GitHub repository: %s (%s, shallow clone)\n", h.Source.RepoURL, ref)
		if h.Source.PatchRef != "" {
			fmt.Fprintf(&b, "- Security patch: %s (fixed) — source/ is the vulnerable version before it\n", h.Source.PatchRef)
		}
	case "upload":
		fmt.Fprintf(&b, "- Uploaded build: %s/input/%s (%d bytes, detected: %s)\n", huntDir, h.Source.FileName, h.Source.FileSize, h.ArtifactKind)
	}
	fmt.Fprintf(&b, "- Hunt directory (absolute): %s\n", huntDir)
	fmt.Fprintf(&b, "  - source/ — checkout or unpacked archive\n  - decompiled/ — decompiler output\n  - poc/ — put every PoC, build script and its output here\n  - report/ — put the reports here\n")
	b.WriteString("\n## Preparation already done\n\n")
	for _, st := range h.Steps {
		mark := "ok"
		if !st.OK {
			mark = "TODO"
		}
		fmt.Fprintf(&b, "- [%s] %s: %s\n", mark, st.Kind, strings.ReplaceAll(st.Detail, "\n", " "))
	}
	if h.Notes != "" {
		fmt.Fprintf(&b, "\n## Focus from the requester\n\n%s\n", h.Notes)
	}
	if h.Source.PatchRef != "" {
		b.WriteString(patchDiffBrief(huntDir))
	}
	b.WriteString(`
## Method

1. Orient. Identify languages, frameworks, entry points and trust boundaries (HTTP routes, RPC/IPC handlers, CLI args, file/format parsers, deserializers, auth and session code, native bridges, exported Android components, deep links). Record the exact version / commit under review. If a TODO step above is left (decompiling, unpacking an installer), finish it first with the app-reverse-engineering, jadx, apktool, android-reverse-engineering or binary-mobile-reversing skills.
2. Review the code. Use the elite-0day-researcher, zero-day-discovery and source-code-hunting skills. Trace attacker-controlled input from sources to dangerous sinks (command/SQL/template/expression execution, deserialization, file paths, SSRF, XXE, crypto misuse, authz checks, memory safety in native code, race conditions). Run available static analysers (semgrep, CodeQL, gosec, bandit, etc.) as leads, never as proof. Do variant analysis of past fixes in the history and the project's security advisories.
3. Check it is new. Before calling a bug a 0-day, compare it with the project's advisories, CHANGELOG, open issues and public CVE/OSV entries for this version. Mark known issues as known, not as findings.
4. Prove it locally. Build and run the target in a local sandbox only (localhost or Docker on this machine, an emulator for mobile). Write a minimal PoC in poc/<short-name>/ with a README that states the exact commands, the environment and the observed result. Run it, capture output as evidence, and confirm it fails after the obvious fix where practical. A bug without a working local PoC is a lead, not a finding.
5. Record. Report each confirmed vulnerability with report_finding: title, severity with CVSS 3.1 vector, CWE, affected version/commit, affected files and lines, root cause, step-by-step reproduction pointing at the PoC files, impact, and a fix.
`)
	fmt.Fprintf(&b, "6. Write the report. For each confirmed finding write report/<short-name>.md in the %s layout (the report export of this task's findings uses the same layout), including a short disclosure note for the maintainer. Do not submit or publish it.\n", platformTitle(style))
	b.WriteString("\n## Rules\n\n- Test only the local copy built from the hunt directory. Never send PoC or exploit traffic to an online, production or third-party system.\n- Do not publish anything: reports are drafts for a human to review and send.\n- Keep secrets found in the code out of the report beyond what is needed to show impact.\n")
	return b.String()
}

func platformTitle(style report.PlatformStyle) string {
	switch style {
	case report.StyleHackerOne:
		return "HackerOne"
	case report.StyleBugcrowd:
		return "Bugcrowd"
	case report.StyleIntigriti:
		return "Intigriti"
	case report.StyleYesWeHack:
		return "YesWeHack"
	case report.StyleImmunefi:
		return "Immunefi"
	case report.StyleGitHub:
		return "GitHub Security Advisory"
	case report.StyleGitLab:
		return "GitLab issue"
	case report.StyleJira:
		return "Jira issue"
	}
	return "ScopeWeaver"
}
