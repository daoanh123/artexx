package db

import (
	"testing"
	"time"
)

func TestAutomaticValidationKind(t *testing.T) {
	d, fid := retestDB(t)
	ctx := t.Context()
	since := time.Now().Add(-time.Hour)
	ids, err := d.FindingsAwaitingValidation(ctx, since, 100)
	if err != nil || !containsID(ids, fid) {
		t.Fatalf("new finding must await validation: %v %v", ids, err)
	}
	if later, _ := d.FindingsAwaitingValidation(ctx, time.Now().Add(time.Hour), 100); containsID(later, fid) {
		t.Fatal("findings before since must be skipped")
	}
	r, _, created, err := d.CreateFindingRetestKind(ctx, fid, "auto", RetestValidation)
	if err != nil || !created || r.Kind != RetestValidation {
		t.Fatalf("create: %+v %v %v", r, created, err)
	}
	if n, _ := d.ActiveValidationCount(ctx); n < 1 {
		t.Fatal("active validation not counted")
	}
	if ids, _ := d.FindingsAwaitingValidation(ctx, since, 100); containsID(ids, fid) {
		t.Fatal("finding with a validation must not be picked again")
	}
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "reproduced", "seen", "request/response"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, _ := d.GetFinding(fid)
	if f.Status != FindingConfirmed {
		t.Fatalf("reproduced validation must confirm a pending finding, got %s", f.Status)
	}

	// "fixed" (not reproducible) from a validation never closes the finding.
	_, fid2 := retestDB(t)
	r2, _, _, err := d.CreateFindingRetestKind(ctx, fid2, "auto", RetestValidation)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.StartFindingRetest(ctx, r2.ID)
	if err := d.RecordFindingRetestResult(ctx, *r2.ConversationID, "fixed", "not reproduced", "x"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r2.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if f2, _ := d.GetFinding(fid2); f2.Status != FindingPending {
		t.Fatalf("validation must not auto-close, got %s", f2.Status)
	}
	// Manual retests keep their kind and old behaviour.
	r3, _, _, err := d.CreateFindingRetest(ctx, fid2, "")
	if err != nil || r3.Kind != RetestManual {
		t.Fatalf("manual kind: %+v %v", r3, err)
	}
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}
