package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cskwork/scopeweaver/cloudaudit"
)

// Cloud audit: deterministic, read-only cloud posture checks (ported from
// cain-agent). Analyzers work on exported configuration pasted or uploaded by
// the user; only the storage probe touches the network, and only known cloud
// storage hosts.

const maxCloudAuditBody = 16 << 20

type cloudAuditRequest struct {
	Kind     string              `json:"kind"`
	Provider string              `json:"provider"`
	Content  string              `json:"content"`
	Files    []cloudaudit.TFFile `json:"files"`
	Targets  []string            `json:"targets"`
}

type cloudAuditResponse struct {
	*cloudaudit.Result
	DOT string `json:"dot,omitempty"`
}

func (s *Server) cloudAuditAnalyze(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCloudAuditBody)
	var req cloudAuditRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	var (
		res *cloudaudit.Result
		err error
	)
	switch strings.ToLower(req.Kind) {
	case cloudaudit.KindIAM:
		p := strings.ToLower(req.Provider)
		if p != "" && p != "aws" && p != "aliyun" && p != "tencent" {
			writeErr(w, http.StatusBadRequest, "provider must be aws, aliyun, tencent or empty")
			return
		}
		res, err = cloudaudit.AnalyzeIAM([]byte(req.Content), p)
	case cloudaudit.KindK8s:
		res, err = cloudaudit.AnalyzeK8sRBAC([]byte(req.Content))
	case cloudaudit.KindTerraform:
		files := req.Files
		if strings.TrimSpace(req.Content) != "" {
			files = append(files, cloudaudit.TFFile{Name: "input.tf", Content: req.Content})
		}
		if len(files) == 0 {
			writeErr(w, http.StatusBadRequest, "No Terraform content")
			return
		}
		res, err = cloudaudit.AnalyzeTerraform(files)
	case cloudaudit.KindStorage:
		targets := req.Targets
		for _, line := range strings.Split(req.Content, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
		if len(targets) == 0 {
			writeErr(w, http.StatusBadRequest, "No storage targets")
			return
		}
		res = cloudaudit.ProbeStorage(r.Context(), nil, targets)
	default:
		writeErr(w, http.StatusBadRequest, "kind must be iam, k8s, terraform or storage")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out := cloudAuditResponse{Result: res}
	if res.Graph != nil && len(res.Graph.Nodes) > 0 {
		out.DOT = res.Graph.DOT()
	}
	writeJSON(w, http.StatusOK, out)
}
