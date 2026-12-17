package db

import (
	"database/sql"
	"regexp"
	"strings"

	"github.com/cskwork/scopeweaver/locale"
)

// MaxTaskSkillCount bounds one category or task skill set. The shipped skills/
// directory holds a few hundred skills, so this leaves room for "select all"
// while still rejecting runaway payloads.
const MaxTaskSkillCount = 1000

// taskSkillNamePattern matches a skill directory name: the same key the skill
// loader and agent_skill_visibility use (filepath.Base of the skill dir).
var taskSkillNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrTaskSkillsInvalid reports a malformed skill set (bad name or too many).
var ErrTaskSkillsInvalid = locale.NewError("invalid task skill set")

// NormalizeTaskSkillNames trims, de-duplicates and validates skill directory
// names. A nil input stays nil so callers can keep "not provided" distinct
// from "explicitly empty".
func NormalizeTaskSkillNames(names []string) ([]string, error) {
	if names == nil {
		return nil, nil
	}
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		if !taskSkillNamePattern.MatchString(name) {
			return nil, ErrTaskSkillsInvalid
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) > MaxTaskSkillCount {
		return nil, ErrTaskSkillsInvalid
	}
	return out, nil
}

type rowQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

func querySkillNames(q rowQuerier, query string, id int64) ([]string, error) {
	rows, err := q.Query(query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// TaskCategorySkillNames returns the skill preset bound to a category.
func (d *DB) TaskCategorySkillNames(categoryID int64) ([]string, error) {
	return querySkillNames(d, `SELECT skill_name FROM task_category_skills WHERE category_id=$1 ORDER BY skill_name`, categoryID)
}

// hydrateTaskCategorySkills fills TaskCategory.Skills for every category given.
func (d *DB) hydrateTaskCategorySkills(categories ...*TaskCategory) error {
	if len(categories) == 0 {
		return nil
	}
	byID := make(map[int64]*TaskCategory, len(categories))
	ids := make([]int64, 0, len(categories))
	for _, category := range categories {
		if category == nil {
			continue
		}
		category.Skills = []string{}
		byID[category.ID] = category
		ids = append(ids, category.ID)
	}
	rows, err := d.Query(`SELECT category_id, skill_name FROM task_category_skills WHERE category_id=ANY($1::bigint[]) ORDER BY category_id, skill_name`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		if category := byID[id]; category != nil {
			category.Skills = append(category.Skills, name)
		}
	}
	return rows.Err()
}

// SetTaskCategorySkills replaces a category's skill preset. Tasks that were
// already created keep their own copy (task_skills); only new tasks pick up
// the change.
func (d *DB) SetTaskCategorySkills(categoryID int64, names []string) ([]string, error) {
	names, err := NormalizeTaskSkillNames(names)
	if err != nil {
		return nil, err
	}
	if names == nil {
		names = []string{}
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=$1)`, categoryID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrTaskCategoryNotFound
	}
	if _, err := tx.Exec(`DELETE FROM task_category_skills WHERE category_id=$1`, categoryID); err != nil {
		return nil, err
	}
	if len(names) > 0 {
		if _, err := tx.Exec(`
INSERT INTO task_category_skills(category_id, skill_name)
SELECT $1, unnest($2::text[])`, categoryID, names); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.TaskCategorySkillNames(categoryID)
}

// TaskSkillNames returns the skill set a task was created with. Empty means
// the task uses each agent's own skill visibility unchanged.
func (d *DB) TaskSkillNames(taskID int64) ([]string, error) {
	return querySkillNames(d, `SELECT skill_name FROM task_skills WHERE task_id=$1 ORDER BY skill_name`, taskID)
}

// insertTaskSkills stores a new task's skill set inside the creation
// transaction. names == nil means the caller did not choose a set, so the
// category's preset (if any) is copied; a non-nil empty slice means "no task
// skills" even when the category has a preset.
func insertTaskSkills(tx *sql.Tx, taskID int64, categoryID *int64, names []string) error {
	if names == nil {
		if categoryID == nil {
			return nil
		}
		_, err := tx.Exec(`
INSERT INTO task_skills(task_id, skill_name)
SELECT $1, skill_name FROM task_category_skills WHERE category_id=$2
ON CONFLICT DO NOTHING`, taskID, *categoryID)
		return err
	}
	if len(names) == 0 {
		return nil
	}
	_, err := tx.Exec(`
INSERT INTO task_skills(task_id, skill_name)
SELECT $1, unnest($2::text[])
ON CONFLICT DO NOTHING`, taskID, names)
	return err
}
