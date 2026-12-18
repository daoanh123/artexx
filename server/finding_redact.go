package server

import (
	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/redact"
)

// redactFindings scrubs credential-style strings (keys, tokens, cookies,
// passwords, private keys) from the exported text of each finding in place.
// The slice comes from an export query, so the database copy is unaffected.
func redactFindings(fs []*db.DBFinding) {
	for _, f := range fs {
		if f == nil {
			continue
		}
		f.Name = redact.Text(f.Name)
		f.Summary = redact.Text(f.Summary)
		f.Evidence = redact.Text(f.Evidence)
		f.Report = redact.Text(f.Report)
		f.TaskDescription = redact.Text(f.TaskDescription)
	}
}
