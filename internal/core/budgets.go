package core

import (
	"context"
	"strconv"
	"time"
)

// Budget scope kinds. A scope is anything spend is counted against.
const (
	ScopeKey         = "key"
	ScopeTeam        = "team"
	ScopeUser        = "user"
	ScopeMember      = "member"   // scope id: MemberScopeID(team, user)
	ScopeEndUser     = "end_user" // customer
	ScopeOrg         = "org"
	ScopeTag         = "tag"
	ScopeAccessGroup = "access_group"
)

// MemberScopeID is the budget-scope id of one (team, user) membership. The team id is length-prefixed so two
// different pairs can never produce the same id, whatever characters the ids contain.
func MemberScopeID(teamID, userID string) string {
	return strconv.Itoa(len(teamID)) + ":" + teamID + ":" + userID
}

// BudgetWindow is one of several concurrent budget windows of an entity (LiteLLM: budget_limits), e.g. a
// daily AND a monthly limit on the same key. Duration identifies the window inside its entity. The entity
// record carries the configuration (Duration, MaxBudget); Spend and ResetAt are counters kept by the store.
type BudgetWindow struct {
	Duration  string     `json:"budget_duration"`
	MaxBudget float64    `json:"max_budget"`
	Spend     float64    `json:"spend"`
	ResetAt   *time.Time `json:"reset_at"`
}

// PoolBudget is the shared budget of a pool scope: an organization, a request tag or a model access group.
// Every request that draws on the pool is charged to it, whichever key made the request.
type PoolBudget struct {
	Kind           string         `json:"-"`
	ID             string         `json:"-"`
	MaxBudget      *float64       `json:"max_budget"`
	SoftBudget     *float64       `json:"soft_budget"`
	BudgetDuration string         `json:"budget_duration"`
	BudgetResetAt  *time.Time     `json:"budget_reset_at"`
	Spend          float64        `json:"spend"`
	TotalSpend     float64        `json:"total_spend"`
	Windows        []BudgetWindow `json:"budget_limits,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// Charge names one pool scope a request is charged to in addition to its key / team / user / customer.
type Charge struct {
	Kind string `json:"k"`
	ID   string `json:"id"`
}

// OrgMember is one member of an organization.
type OrgMember struct {
	UserID string `json:"user_id"`
	Role   string `json:"user_role"` // OrgRoleAdmin | OrgRoleUser
}

// Organization member roles.
const (
	OrgRoleAdmin = "org_admin"     // may manage the organization's teams, their keys and members
	OrgRoleUser  = "internal_user" // listed member without management rights
)

// OrgRecord is an organization (事业部 / 子公司): a group of teams under one shared budget, model allow-list
// and rate limit. Its budget lives in the pool scope (ScopeOrg, ID).
type OrgRecord struct {
	ID        string         `json:"organization_id"`
	Alias     string         `json:"organization_alias"`
	Models    []string       `json:"models"`
	RPM       int64          `json:"rpm_limit"`
	TPM       int64          `json:"tpm_limit"`
	Blocked   bool           `json:"blocked"`
	Members   []OrgMember    `json:"members"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	CreatedBy string         `json:"created_by"`
}

// TagRecord is a declared request tag (LiteLLM: /tag/new). Its optional budget lives in the pool scope
// (ScopeTag, Name).
type TagRecord struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Models      []string  `json:"models"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedBy   string    `json:"created_by"`
}

// Document kinds held by BudgetStore's document table.
const (
	DocOrg = "org"
	DocTag = "tag"
)

// BudgetStore is the part of the persistence layer behind multi-window budgets, pooled budgets and the
// low-cardinality management objects (organizations, tags). The database store implements it next to Store.
type BudgetStore interface {
	// ListBudgetWindows returns the windows (not the main budget) of a scope, ordered by duration.
	ListBudgetWindows(ctx context.Context, kind, id string) ([]BudgetWindow, error)
	// SetBudgetWindows makes ws the scope's set of windows. A window whose duration already exists keeps its
	// spend and reset time (only its limit changes); new windows start with the given Spend and ResetAt;
	// windows not in ws are deleted. With fresh, every existing window of the scope is discarded first
	// (used when the entity itself is being created, so a reused id never inherits old counters).
	SetBudgetWindows(ctx context.Context, kind, id string, ws []BudgetWindow, fresh bool) error
	// ResetBudgetWindow zeroes one window (slot = its duration; "" = a pool's main budget) and stores the
	// next reset time, only while the stored reset time is still <= now (compare-and-set across replicas).
	ResetBudgetWindow(ctx context.Context, kind, id, slot string, now, next time.Time) error
	// DeleteBudgetScope removes every window and the pool budget of a scope.
	DeleteBudgetScope(ctx context.Context, kind, id string) error

	// GetPool returns the pool budget (with its windows) or ErrStoreNotFound.
	GetPool(ctx context.Context, kind, id string) (*PoolBudget, error)
	// PutPool creates the pool budget or overwrites its settings (limit, soft limit, duration, reset time);
	// spend and total_spend of an existing pool are kept.
	PutPool(ctx context.Context, p *PoolBudget) error
	// ListPools returns the pool budgets of one kind (without windows).
	ListPools(ctx context.Context, kind string) ([]PoolBudget, error)

	// PutDoc stores a JSON document under (kind, id); with create it fails with a conflict when it exists.
	PutDoc(ctx context.Context, kind, id string, body []byte, create bool) error
	GetDoc(ctx context.Context, kind, id string) ([]byte, error) // ErrStoreNotFound when missing
	DeleteDoc(ctx context.Context, kind, id string) error        // ErrStoreNotFound when missing
	// ListDocs returns every document of a kind ordered by id.
	ListDocs(ctx context.Context, kind string) ([][]byte, error)

	// ListTeamsByOrg returns the teams that belong to the organization.
	ListTeamsByOrg(ctx context.Context, orgID string) ([]TeamRecord, error)
}
