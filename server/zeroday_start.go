package server

import (
	"errors"
	"strings"
	"time"

	"github.com/cskwork/scopeweaver/locale"
)

// startGitHubZeroDay opens a 0-day hunt on a GitHub repository at ref (tag,
// branch or empty for the default branch) without an HTTP request: the
// source is cloned locally, reviewed, built and proven with a local PoC
// exactly like a hunt started from the 0-day page.
func (s *Server) startGitHubZeroDay(name, repoURL, ref, platform, notes string, lang locale.Lang) (*zeroDayHunt, error) {
	cloneURL, owner, repo, treeRef, ok := parseGitHubRepo(repoURL)
	if !ok {
		return nil, errors.New("not a GitHub repository: " + repoURL)
	}
	if ref == "" {
		ref = treeRef
	}
	if !validGitRef(ref) {
		return nil, errors.New("invalid branch or tag: " + ref)
	}
	now := time.Now().UTC()
	h := &zeroDayHunt{
		ID: newZeroDayID(now), Name: truncateRunes(strings.TrimSpace(name), 120), Platform: platform,
		Notes: truncateRunes(notes, 8000), Status: huntPreparing, CreatedAt: now, Language: lang,
		Steps:  []zeroDayStep{},
		Source: zeroDaySource{Kind: "github", RepoURL: strings.TrimSuffix(cloneURL, ".git"), Ref: ref},
	}
	if h.Name == "" {
		h.Name = owner + "/" + repo
	}
	h.Dir = zeroDayDirName + "/" + h.ID
	if err := s.saveZeroDayHunt(h); err != nil {
		return nil, err
	}
	if !s.startBackgroundWork(func() { s.runZeroDayHunt(h) }) {
		h.Status, h.Error = huntFailed, "server shutting down"
		_ = s.saveZeroDayHunt(h)
		return nil, errors.New("the server is shutting down")
	}
	return h, nil
}
