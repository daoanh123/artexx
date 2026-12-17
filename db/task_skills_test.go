package db

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestNormalizeTaskSkillNames(t *testing.T) {
	if got, err := NormalizeTaskSkillNames(nil); err != nil || got != nil {
		t.Fatalf("nil input = %v, %v; want nil, nil", got, err)
	}
	got, err := NormalizeTaskSkillNames([]string{" web-pentest ", "", "web-pentest", "api-recon"})
	if err != nil || !reflect.DeepEqual(got, []string{"web-pentest", "api-recon"}) {
		t.Fatalf("normalized = %v, %v", got, err)
	}
	for _, bad := range []string{"../etc", "a b", "-x", "x/y"} {
		if _, err := NormalizeTaskSkillNames([]string{bad}); !errors.Is(err, ErrTaskSkillsInvalid) {
			t.Fatalf("%q error = %v, want ErrTaskSkillsInvalid", bad, err)
		}
	}
	many := make([]string, MaxTaskSkillCount+1)
	for i := range many {
		many[i] = fmt.Sprintf("s%d", i)
	}
	if _, err := NormalizeTaskSkillNames(many); !errors.Is(err, ErrTaskSkillsInvalid) {
		t.Fatalf("too many error = %v", err)
	}
}

func TestTaskCategorySkillPreset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	category, err := d.CreateTaskCategory(fmt.Sprintf("Skill preset %d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCategory(category.ID) })
	if category.Skills == nil || len(category.Skills) != 0 {
		t.Fatalf("new category skills = %#v, want empty", category.Skills)
	}
	skills, err := d.SetTaskCategorySkills(category.ID, []string{"web-pentest", "api-recon", "web-pentest"})
	if err != nil || !reflect.DeepEqual(skills, []string{"api-recon", "web-pentest"}) {
		t.Fatalf("set skills = %v, %v", skills, err)
	}
	loaded, err := d.GetTaskCategory(category.ID)
	if err != nil || !reflect.DeepEqual(loaded.Skills, []string{"api-recon", "web-pentest"}) {
		t.Fatalf("get category = %+v, %v", loaded, err)
	}
	list, err := d.ListTaskCategories()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range list {
		if c.ID == category.ID {
			found = reflect.DeepEqual(c.Skills, []string{"api-recon", "web-pentest"})
		}
	}
	if !found {
		t.Fatal("listed category is missing its skill preset")
	}
	if _, err := d.SetTaskCategorySkills(-1, []string{"x"}); !errors.Is(err, ErrTaskCategoryNotFound) {
		t.Fatalf("missing category error = %v", err)
	}

	// nil SkillNames copies the category preset.
	inherited, err := d.CreateTaskWithOptions("inherits", "goal", TaskCreateOptions{CategoryID: &category.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(inherited.ID) })
	if got, err := d.TaskSkillNames(inherited.ID); err != nil || !reflect.DeepEqual(got, []string{"api-recon", "web-pentest"}) {
		t.Fatalf("inherited skills = %v, %v", got, err)
	}

	// An explicit selection wins over the preset.
	custom, err := d.CreateTaskWithOptions("custom", "goal", TaskCreateOptions{CategoryID: &category.ID, SkillNames: []string{"osint-recon"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(custom.ID) })
	if got, err := d.TaskSkillNames(custom.ID); err != nil || !reflect.DeepEqual(got, []string{"osint-recon"}) {
		t.Fatalf("custom skills = %v, %v", got, err)
	}

	// An explicit empty selection keeps the task on agent defaults.
	none, err := d.CreateTaskWithOptions("none", "goal", TaskCreateOptions{CategoryID: &category.ID, SkillNames: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(none.ID) })
	if got, err := d.TaskSkillNames(none.ID); err != nil || len(got) != 0 {
		t.Fatalf("empty selection skills = %v, %v", got, err)
	}

	// Changing the preset later does not rewrite existing tasks.
	if _, err := d.SetTaskCategorySkills(category.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.TaskSkillNames(inherited.ID); len(got) != 2 {
		t.Fatalf("existing task skills changed to %v", got)
	}
}
