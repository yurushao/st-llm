package core

import (
	"context"
	"time"
)

// Team member roles (LiteLLM: "admin" | "user").
const (
	TeamRoleAdmin = "admin" // may manage the team's keys and members (delegated administration)
	TeamRoleUser  = "user"
)

// TeamMember is the membership of one user in one team, with the member's own budget inside that team
// (LiteLLM: max_budget_in_team). Spend counts what the member's keys of this team have used.
type TeamMember struct {
	TeamID         string     `json:"team_id"`
	UserID         string     `json:"user_id"`
	Role           string     `json:"role"`
	MaxBudget      *float64   `json:"max_budget_in_team"` // CNY, nil = unlimited
	BudgetDuration string     `json:"budget_duration"`
	BudgetResetAt  *time.Time `json:"budget_reset_at"`
	Spend          float64    `json:"spend"`
	TotalSpend     float64    `json:"total_spend"`
	CreatedAt      time.Time  `json:"created_at"`
	// Email is the member's e-mail address from the user record. Read-only: filled by ListTeamMembers.
	Email string `json:"user_email"`
	// BudgetID links a reusable budget that supplies the member's limit while it exists.
	BudgetID     string         `json:"budget_id"`
	BudgetLimits []BudgetWindow `json:"budget_limits"`
}

// EndUserRecord is a "customer": the party named by the request's `user` field. It carries its own budget,
// a block flag and a region restriction, independent of the key that makes the call.
type EndUserRecord struct {
	ID             string         `json:"user_id"`
	Alias          string         `json:"alias"`
	Blocked        bool           `json:"blocked"`
	MaxBudget      *float64       `json:"max_budget"`
	BudgetDuration string         `json:"budget_duration"`
	BudgetResetAt  *time.Time     `json:"budget_reset_at"`
	Spend          float64        `json:"spend"`
	TotalSpend     float64        `json:"total_spend"`
	AllowedRegion  string         `json:"allowed_model_region"` // "" | RegionCN | RegionPrivate | RegionGlobal | "eu" | "us"
	DefaultModel   string         `json:"default_model"`
	BudgetID       string         `json:"budget_id"` // optional reusable budget; when set it supplies max_budget / budget_duration
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
	BudgetLimits   []BudgetWindow `json:"budget_limits"`
}

// BudgetRecord is a reusable budget definition (LiteLLM: LiteLLM_BudgetTable) referenced by budget_id.
type BudgetRecord struct {
	ID             string         `json:"budget_id"`
	MaxBudget      *float64       `json:"max_budget"`
	SoftBudget     *float64       `json:"soft_budget"`
	BudgetDuration string         `json:"budget_duration"`
	RPM            int64          `json:"rpm_limit"`
	TPM            int64          `json:"tpm_limit"`
	MaxParallel    int            `json:"max_parallel_requests"`
	ModelMaxBudget map[string]any `json:"model_max_budget"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	CreatedBy      string         `json:"created_by"`
}

// AccessGroupRecord is a model access group defined at runtime: a name that keys and teams may list in `models`
// to be granted every model group in Models. Groups can also be declared per deployment in the config file
// (model_info.access_groups); both sources are merged.
type AccessGroupRecord struct {
	Name      string    `json:"access_group"`
	Models    []string  `json:"model_names"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by"`
}

// DeletedKey is the tombstone kept after a key is deleted, so audits and /key/info can still name it.
// It never authenticates: the row lives outside the keys table.
type DeletedKey struct {
	Key       KeyRecord `json:"key"`
	DeletedAt time.Time `json:"deleted_at"`
	DeletedBy string    `json:"deleted_by"`
}

// IdentityStore is the part of the persistence layer behind team membership, customers, reusable budgets
// and key tombstones. The database store implements it next to Store; components
// that receive a plain Store must treat a missing IdentityStore as "feature unavailable" and fail closed.
type IdentityStore interface {
	// UpsertTeamMember creates the membership or overwrites its role and budget settings (never its spend).
	UpsertTeamMember(ctx context.Context, m *TeamMember) error
	GetTeamMember(ctx context.Context, teamID, userID string) (*TeamMember, error)
	DeleteTeamMember(ctx context.Context, teamID, userID string) error
	ListTeamMembers(ctx context.Context, teamID string) ([]TeamMember, error)
	// ListUserMemberships returns every team the user belongs to.
	ListUserMemberships(ctx context.Context, userID string) ([]TeamMember, error)
	// ResetMemberBudget is ResetBudget for a membership (compare-and-set on budget_reset_at).
	ResetMemberBudget(ctx context.Context, teamID, userID string, now, next time.Time) error
	GetUserByEmail(ctx context.Context, email string) (*UserRecord, error)

	CreateEndUser(ctx context.Context, u *EndUserRecord) error
	GetEndUser(ctx context.Context, id string) (*EndUserRecord, error)
	UpdateEndUser(ctx context.Context, u *EndUserRecord) error // spend / total_spend / created_at untouched
	DeleteEndUser(ctx context.Context, id string) error
	ListEndUsers(ctx context.Context, p Page) ([]EndUserRecord, int, error)
	ResetEndUserBudget(ctx context.Context, id string, now, next time.Time) error

	CreateBudget(ctx context.Context, b *BudgetRecord) error
	GetBudget(ctx context.Context, id string) (*BudgetRecord, error)
	UpdateBudget(ctx context.Context, b *BudgetRecord) error
	DeleteBudget(ctx context.Context, id string) error
	ListBudgets(ctx context.Context) ([]BudgetRecord, error)

	// DeleteKeyTombstone deletes a key and records its tombstone in one transaction.
	DeleteKeyTombstone(ctx context.Context, hash, deletedBy string) error
	GetDeletedKey(ctx context.Context, hash string) (*DeletedKey, error)

	UpsertAccessGroup(ctx context.Context, g *AccessGroupRecord) error
	GetAccessGroup(ctx context.Context, name string) (*AccessGroupRecord, error)
	DeleteAccessGroup(ctx context.Context, name string) error
	ListAccessGroups(ctx context.Context) ([]AccessGroupRecord, error)

	// GetSetting returns a gateway setting stored at runtime ("" when unset); SetSetting overwrites it.
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// ObjectRecord is the ownership record of one upstream object (uploaded file or batch) created through the
// gateway. Object holds the last upstream representation seen (JSON).
type ObjectRecord struct {
	Kind  string // "file" | "batch" | "video" | "vector_store" | "ft_job" | "assistant" | "thread" | "run" | "container"
	ID    string // upstream object id
	Owner string // tenant scope: "team:<id>" | "key:<hash>" | "user:<id>" | "master"

	KeyHash, KeyAlias, TeamID, UserID string

	DeploymentID, ModelGroup, Model, Provider, APIBase string

	Purpose   string
	Checked   bool
	CreatedAt int64 // unix seconds, as reported to clients
	Object    []byte
	Billed    bool
	// Meta is gateway-side metadata (JSON; see ObjectMetaStore). Written on insert, afterwards only through
	// SetObjectMeta: PutObject never overwrites it.
	Meta []byte
}

// ObjectStore persists ObjectRecords in the database, so every replica sees the same ownership index.
type ObjectStore interface {
	// PutObject inserts the record or overwrites every column of an existing (Kind, ID) EXCEPT Billed and
	// the insertion order: Billed only ever changes through MarkObjectBilled.
	PutObject(ctx context.Context, o *ObjectRecord) error
	GetObject(ctx context.Context, kind, id string) (*ObjectRecord, error) // ErrStoreNotFound when missing
	DeleteObject(ctx context.Context, kind, id string) error               // deleting a missing object is not an error
	// ListObjects returns the objects of one kind in insertion order; owner "" lists every tenant's.
	ListObjects(ctx context.Context, kind, owner string) ([]ObjectRecord, error)
	// MarkObjectBilled atomically sets Billed and reports whether this call flipped it (compare-and-set):
	// of any number of concurrent callers on any replica exactly one gets true.
	MarkObjectBilled(ctx context.Context, kind, id string) (bool, error)
}

// ObjectMetaStore is implemented by stores that keep gateway-side metadata next to an ObjectRecord.
type ObjectMetaStore interface {
	// SetObjectMeta replaces the Meta of an existing object; a missing object is not an error.
	SetObjectMeta(ctx context.Context, kind, id string, meta []byte) error
}

// Daily rollup bucket kinds.
const (
	DailyEntity   = "e" // per key / team / user / model group / provider
	DailyCustomer = "c" // per customer (end user)
	DailyTag      = "t" // per request tag
)

// DailyQuery selects rows of the daily spend rollup. Days are "YYYY-MM-DD" in the gateway's timezone, inclusive.
type DailyQuery struct {
	Kind             string // Daily* constant; "" = DailyEntity
	StartDay, EndDay string // "" = unbounded
	KeyHashes        []string
	TeamIDs          []string
	UserIDs          []string
	EndUsers         []string
	Tags             []string
	ProjectIDs       []string // DailyProject only
	ModelGroup       string
	// GroupBy lists the dimensions of a result row: "day", "key", "team", "user", "end_user", "model",
	// "provider", "tag", "project". Empty = one total row.
	GroupBy []string
	// DayDesc orders by day descending (then the other dimensions ascending); the default is ascending.
	DayDesc bool
	// BySpend orders by spend descending instead.
	BySpend bool
	Page
}

// DailyRow is one aggregated bucket of the rollup; only the dimensions named in GroupBy are filled.
type DailyRow struct {
	Day, KeyHash, TeamID, UserID, EndUser, ModelGroup, Provider, Tag string
	ProjectID                                                        string

	Requests, Successes, Failures                                int64
	PromptTokens, CompletionTokens, CacheReadTokens, TotalTokens int64
	CacheHits                                                    int64
	Spend                                                        float64
}

// ReportStore serves usage reports from the daily rollup that WriteSpend maintains in the same transaction
// as the log rows (so it shares their exactly-once guarantee) and from the request-tag index.
type ReportStore interface {
	// DailySpend returns one page of aggregated rollup rows and the total number of groups matching q.
	DailySpend(ctx context.Context, q DailyQuery) ([]DailyRow, int, error)
	// PurgeRollups deletes rollup buckets older than beforeDay ("YYYY-MM-DD"). Returns rows deleted.
	PurgeRollups(ctx context.Context, beforeDay string) (int64, error)
	// DeleteTeamWithKeys deletes a team, its memberships, its projects and (as tombstones) every key bound to
	// it, in one transaction. It returns the hashes of the deleted keys. ErrStoreNotFound when the team does not exist.
	DeleteTeamWithKeys(ctx context.Context, teamID, deletedBy string) ([]string, error)
	// CountEndUsers returns the number of customer records.
	CountEndUsers(ctx context.Context) (int, error)
}
