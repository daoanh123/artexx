package server

import (
	"context"
	"reflect"
	"testing"

	"github.com/cskwork/scopeweaver/agent"
	"github.com/cskwork/scopeweaver/db"
	"github.com/cskwork/scopeweaver/internal/dbtest"
)

func TestWithTaskSkillsAddsCategoryPresetToTaskAgents(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()

	task, err := pg.CreateTaskWithOptions("skills", "goal", db.TaskCreateOptions{SkillNames: []string{"web-pentest", "api-recon"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID})

	if got := withTaskSkills(ctx, pg, "worker", []string{"api-recon"}); !reflect.DeepEqual(got, []string{"api-recon", "web-pentest"}) {
		t.Fatalf("worker skills = %v", got)
	}
	if got := withTaskSkills(ctx, pg, "worker", nil); !reflect.DeepEqual(got, []string{"api-recon", "web-pentest"}) {
		t.Fatalf("worker without own skills = %v", got)
	}
	// A planner configured without skills stays without skills.
	if got := withTaskSkills(ctx, pg, "planner", nil); len(got) != 0 {
		t.Fatalf("planner without own skills = %v", got)
	}
	if got := withTaskSkills(ctx, pg, "planner", []string{"osint"}); !reflect.DeepEqual(got, []string{"osint", "api-recon", "web-pentest"}) {
		t.Fatalf("planner with own skills = %v", got)
	}
	// Chat sessions (no task) are unchanged.
	if got := withTaskSkills(context.Background(), pg, "worker", []string{"x"}); !reflect.DeepEqual(got, []string{"x"}) {
		t.Fatalf("no-task skills = %v", got)
	}
}
