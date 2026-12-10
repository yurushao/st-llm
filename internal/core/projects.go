package core

import (
	"context"
	"time"
)

// ScopeProject is the budget scope kind of a project: its pooled budget (and budget windows) is shared by
// every key of the project.
const ScopeProject = "project"

// DailyProject is the daily-rollup bucket kind with a project dimension: one bucket per (day, project, key,
// team, model group, provider), written only for requests of project keys.
const DailyProject = "p"

// ProjectRecord is a project (项目): a level below the team. It belongs to exactly one team (and through it
// to the team's organization) and caps the keys attached to it: model allow-list, block flag, rate limits
// and — in the pool scope (ScopeProject, ID) — a shared budget with optional budget windows.
type ProjectRecord struct {
	ID          string   `json:"project_id"`
	Alias       string   `json:"project_alias"`
	Description string   `json:"description"`
	TeamID      string   `json:"team_id"`
	Models      []string `json:"models"`
	Blocked     bool     `json:"blocked"`
	RPM         int64    `json:"rpm_limit"`
	TPM         int64    `json:"tpm_limit"`
	MaxParallel int      `json:"max_parallel_requests"`
	// ModelRPM / ModelTPM limit single model groups for the project as a whole (LiteLLM: model_rpm_limit,
	// model_tpm_limit).
	ModelRPM  map[string]int64 `json:"model_rpm_limit"`
	ModelTPM  map[string]int64 `json:"model_tpm_limit"`
	Metadata  map[string]any   `json:"metadata"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
	CreatedBy string           `json:"created_by"`
	UpdatedBy string           `json:"updated_by"`
}

// ProjectFilter selects projects. TeamIDs == nil lists every team's; an empty non-nil slice matches nothing.
type ProjectFilter struct {
	TeamIDs []string
	Page
}

// ProjectStore persists projects. A project's budget lives in BudgetStore under (ScopeProject, id).
type ProjectStore interface {
	// CreateProject inserts the project (409 conflict when the id exists) and, in the same transaction,
	// replaces whatever budget rows a deleted project of the same id may have left with a fresh pool budget,
	// so the project's spend is counted from its first request and a reused id inherits no counters.
	CreateProject(ctx context.Context, p *ProjectRecord, pool *PoolBudget, windows []BudgetWindow) error
	GetProject(ctx context.Context, id string) (*ProjectRecord, error) // ErrStoreNotFound when missing
	// UpdateProject overwrites the record (created_at / created_by are kept by the caller).
	UpdateProject(ctx context.Context, p *ProjectRecord) error
	// ListProjects returns one page ordered by creation time (oldest first) and the total number of matches.
	ListProjects(ctx context.Context, f ProjectFilter) ([]ProjectRecord, int, error)
	// DeleteProject deletes a project and its budget rows unless keys are still attached to it: it returns
	// the number of attached keys (the project is deleted only when that is 0) and ErrStoreNotFound when the
	// project does not exist. Check and delete run in one transaction.
	DeleteProject(ctx context.Context, id string) (keys int, err error)
	// ProjectBudgets returns the pool budgets (with their windows) of the given projects in one pass, keyed
	// by project id; projects without budget rows are absent.
	ProjectBudgets(ctx context.Context, ids []string) (map[string]*PoolBudget, error)
	// MoveProject changes the project's team unless keys are attached (same contract as DeleteProject).
	MoveProject(ctx context.Context, p *ProjectRecord) (keys int, err error)
}
