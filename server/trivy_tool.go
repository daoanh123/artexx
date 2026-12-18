package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const trivyTimeout = 15 * time.Minute

var imageRefRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$`)

type trivyReport struct {
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Vulnerabilities []struct {
			ID        string `json:"VulnerabilityID"`
			Pkg       string `json:"PkgName"`
			Installed string `json:"InstalledVersion"`
			Fixed     string `json:"FixedVersion"`
			Severity  string `json:"Severity"`
			Title     string `json:"Title"`
		} `json:"Vulnerabilities"`
		Secrets []struct {
			RuleID   string `json:"RuleID"`
			Category string `json:"Category"`
			Severity string `json:"Severity"`
			Title    string `json:"Title"`
		} `json:"Secrets"`
	} `json:"Results"`
}

var severityRank = map[string]int{"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 1}

// scanImageTool runs Trivy (if installed on the server) against a container
// image, read-only: Trivy pulls layers into its own cache but never pushes or
// runs the image. Severity is Trivy's (CVSS/vendor based), never a model's.
func (s *Server) scanImageTool() actool.CoreTool {
	return wrTool("scan_container_image",
		"Scan a container image for known vulnerabilities (OS and language packages) and embedded secrets with Trivy, if Trivy is installed on the server (method from cain-agent's docker_image module). Read-only: the image is never run or pushed. "+
			"Returns counts per severity, the most severe findings with fixed versions, secrets found (rule and file, never the value) and the path of the full JSON report. Use for images that are in scope (e.g. found in a registry, compose file or CI config).",
		objSchema(map[string]any{
			"image":        strParam("Image reference, e.g. nginx:1.25, ghcr.io/org/app@sha256:..."),
			"username":     strParam("Optional registry username for a private image (used for this scan only, never stored)"),
			"password":     strParam("Optional registry password or token (used for this scan only, never stored)"),
			"min_severity": map[string]any{"type": "string", "enum": []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}, "description": "Lowest severity to list (default MEDIUM)"},
		}, "image"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Image       string `json:"image"`
				Username    string `json:"username"`
				Password    string `json:"password"`
				MinSeverity string `json:"min_severity"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			a.Image = strings.TrimSpace(a.Image)
			if !imageRefRe.MatchString(a.Image) || strings.HasPrefix(a.Image, "-") {
				return actool.Errorf("image must be a plain image reference such as nginx:1.25"), nil
			}
			bin, err := exec.LookPath("trivy")
			if err != nil {
				return actool.Errorf("trivy is not installed on the server: install it (https://trivy.dev, e.g. `brew install trivy` or the official apt/rpm repo) and retry"), nil
			}
			min := severityRank[strings.ToUpper(a.MinSeverity)]
			if min == 0 {
				min = severityRank["MEDIUM"]
			}
			dir := filepath.Join(s.m.dir, "containers")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			name := regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(a.Image, "_")
			out := filepath.Join(dir, fmt.Sprintf("%s-%s.json", truncateRunes(name, 80), time.Now().UTC().Format("20060102-150405")))
			cctx, cancel := context.WithTimeout(ctx, trivyTimeout)
			defer cancel()
			cmd := exec.CommandContext(cctx, bin, "image", "--quiet", "--format", "json", "--scanners", "vuln,secret", "--output", out, "--", a.Image)
			cmd.Env = append(os.Environ(), "TRIVY_SKIP_VERSION_CHECK=true", "TRIVY_DISABLE_TELEMETRY=true")
			if a.Username != "" {
				cmd.Env = append(cmd.Env, "TRIVY_USERNAME="+a.Username, "TRIVY_PASSWORD="+a.Password)
			}
			if p := s.m.ProxyAddr(); p != "" && s.m.ProxyCACert() == "" {
				cmd.Env = append(cmd.Env, "HTTPS_PROXY="+p, "HTTP_PROXY="+p)
			}
			if msg, err := cmd.CombinedOutput(); err != nil {
				return actool.Errorf(fmt.Sprintf("trivy failed: %v %s", err, truncateRunes(strings.TrimSpace(string(msg)), 1500))), nil
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("read trivy report: %v", err)), nil
			}
			var rep trivyReport
			if err := json.Unmarshal(raw, &rep); err != nil {
				return actool.Errorf(fmt.Sprintf("parse trivy report: %v", err)), nil
			}
			counts := map[string]int{}
			type vuln struct {
				ID, Pkg, Installed, Fixed, Severity, Title, Target string
			}
			var vulns []vuln
			var secrets []map[string]string
			for _, r := range rep.Results {
				for _, v := range r.Vulnerabilities {
					counts[v.Severity]++
					if severityRank[v.Severity] >= min {
						vulns = append(vulns, vuln{v.ID, v.Pkg, v.Installed, v.Fixed, v.Severity, truncateRunes(v.Title, 160), r.Target})
					}
				}
				for _, sc := range r.Secrets {
					secrets = append(secrets, map[string]string{"rule": sc.RuleID, "category": sc.Category, "severity": sc.Severity, "title": sc.Title, "file": r.Target})
				}
			}
			sort.SliceStable(vulns, func(i, j int) bool {
				if severityRank[vulns[i].Severity] != severityRank[vulns[j].Severity] {
					return severityRank[vulns[i].Severity] > severityRank[vulns[j].Severity]
				}
				return vulns[i].Fixed != "" && vulns[j].Fixed == ""
			})
			listed := len(vulns)
			if len(vulns) > 60 {
				vulns = vulns[:60]
			}
			return jsonResult(map[string]any{
				"image": a.Image, "report": out, "counts": counts, "listed": listed,
				"vulnerabilities": vulns, "secrets": secrets,
				"next": "Check reachability before reporting: a CVE in an unused package is informational. Fixed versions show the upgrade path.",
			})
		})
}
