package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"stllm/internal/core"
)

// Ownership index for uploaded files and batches.
//
// Files and batches live in the upstream provider account, which every tenant of a deployment shares. The gateway
// therefore records who created each object and on which deployment, and refuses any access to an object it has no
// record for. The index lives in the gateway database (table stllm_objects), so every replica sees the same
// records and "bill this batch once" is decided by the database (an atomic compare-and-set), not by one process.

const (
	kindFile  = "file"
	kindBatch = "batch"

	objectStoreTimeout = 5 * time.Second
)

// ownedObject is one file or batch created through the gateway.
type ownedObject struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`    // upstream object id
	Owner string `json:"owner"` // tenant scope: "team:<id>" | "key:<hash>" | "user:<id>" | "master"

	KeyHash  string `json:"key_hash,omitempty"` // creator (audit / billing attribution)
	KeyAlias string `json:"key_alias,omitempty"`
	TeamID   string `json:"team_id,omitempty"`
	UserID   string `json:"user_id,omitempty"`

	DepID    string `json:"deployment_id"` // deployment whose provider account holds the object
	Group    string `json:"model_group"`
	Model    string `json:"model"` // public model name the object was addressed with
	Provider string `json:"provider,omitempty"`
	APIBase  string `json:"api_base,omitempty"` // lets the object be found again after a credential rotation changed DepID

	Purpose string `json:"purpose,omitempty"` // files
	// Checked marks batch input files whose every line was validated (model access) and rewritten by the gateway.
	Checked bool            `json:"checked,omitempty"`
	Created int64           `json:"created"`
	Object  json.RawMessage `json:"object,omitempty"` // last upstream representation seen
	Billed  bool            `json:"billed,omitempty"` // batches: token spend reconciled
	// Meta is what the gateway itself knows about the object (objMeta as JSON; see objects.go). Stored when the
	// object is first Put; afterwards only SetMeta changes it.
	Meta json.RawMessage `json:"meta,omitempty"`
}

// objectStore persists ownedObjects. Implementations must be safe for concurrent use and durable: Put, Delete and
// MarkBilled return only after the change is committed.
type objectStore interface {
	// Put inserts the object or replaces the data of an existing (Kind, ID). It never changes the Billed flag of
	// an existing object: that only moves through MarkBilled.
	Put(o *ownedObject) error
	// Get returns the object. ok is false when it does not exist AND when the store could not be read: callers
	// treat both as "no record", which refuses access (fail closed).
	Get(kind, id string) (*ownedObject, bool)
	Delete(kind, id string) error
	// List returns the objects of one kind in creation order; owner "" lists every tenant's.
	List(kind, owner string) []*ownedObject
	// MarkBilled sets Billed and reports whether this call was the one that flipped it (compare-and-set, atomic
	// across replicas).
	MarkBilled(kind, id string) (bool, error)
	// SetMeta replaces the gateway-side metadata of an existing object.
	SetMeta(kind, id string, meta []byte) error
	Close() error
}

// dbObjectStore keeps the index in the gateway database.
type dbObjectStore struct {
	db  core.ObjectStore
	log *slog.Logger
}

// newObjectStore returns the database-backed index, or an error when the configured store cannot hold it.
func newObjectStore(store core.Store, log *slog.Logger) (objectStore, error) {
	db, ok := store.(core.ObjectStore)
	if !ok {
		return nil, errors.New("当前存储后端不支持文件/批任务归属索引")
	}
	return &dbObjectStore{db: db, log: log}, nil
}

func objCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), objectStoreTimeout)
}

func toRecord(o *ownedObject) *core.ObjectRecord {
	return &core.ObjectRecord{
		Kind: o.Kind, ID: o.ID, Owner: o.Owner, KeyHash: o.KeyHash, KeyAlias: o.KeyAlias, TeamID: o.TeamID, UserID: o.UserID,
		DeploymentID: o.DepID, ModelGroup: o.Group, Model: o.Model, Provider: o.Provider, APIBase: o.APIBase,
		Purpose: o.Purpose, Checked: o.Checked, CreatedAt: o.Created, Object: o.Object, Billed: o.Billed, Meta: o.Meta,
	}
}

func fromRecord(r *core.ObjectRecord) *ownedObject {
	return &ownedObject{
		Kind: r.Kind, ID: r.ID, Owner: r.Owner, KeyHash: r.KeyHash, KeyAlias: r.KeyAlias, TeamID: r.TeamID, UserID: r.UserID,
		DepID: r.DeploymentID, Group: r.ModelGroup, Model: r.Model, Provider: r.Provider, APIBase: r.APIBase,
		Purpose: r.Purpose, Checked: r.Checked, Created: r.CreatedAt, Object: r.Object, Billed: r.Billed, Meta: r.Meta,
	}
}

func (s *dbObjectStore) Put(o *ownedObject) error {
	if o == nil || o.ID == "" || o.Kind == "" || o.Owner == "" {
		return errors.New("object store: incomplete object")
	}
	ctx, cancel := objCtx()
	defer cancel()
	return s.db.PutObject(ctx, toRecord(o))
}

func (s *dbObjectStore) Get(kind, id string) (*ownedObject, bool) {
	ctx, cancel := objCtx()
	defer cancel()
	r, err := s.db.GetObject(ctx, kind, id)
	if err != nil {
		if !errors.Is(err, core.ErrStoreNotFound) {
			s.log.Error("读取文件/批任务归属记录失败, 按无记录处理 (拒绝访问)", "kind", kind, "id", id, "err", err)
		}
		return nil, false
	}
	return fromRecord(r), true
}

func (s *dbObjectStore) Delete(kind, id string) error {
	ctx, cancel := objCtx()
	defer cancel()
	return s.db.DeleteObject(ctx, kind, id)
}

func (s *dbObjectStore) List(kind, owner string) []*ownedObject {
	ctx, cancel := objCtx()
	defer cancel()
	recs, err := s.db.ListObjects(ctx, kind, owner)
	if err != nil {
		s.log.Error("列出文件/批任务归属记录失败", "kind", kind, "err", err)
		return nil
	}
	out := make([]*ownedObject, len(recs))
	for i := range recs {
		out[i] = fromRecord(&recs[i])
	}
	return out
}

func (s *dbObjectStore) MarkBilled(kind, id string) (bool, error) {
	ctx, cancel := objCtx()
	defer cancel()
	return s.db.MarkObjectBilled(ctx, kind, id)
}

func (s *dbObjectStore) SetMeta(kind, id string, meta []byte) error {
	ms, ok := s.db.(core.ObjectMetaStore)
	if !ok {
		return errors.New("object store: metadata is not supported by this backend")
	}
	ctx, cancel := objCtx()
	defer cancel()
	return ms.SetObjectMeta(ctx, kind, id, meta)
}

// Close is a no-op: the database handle belongs to the App.
func (s *dbObjectStore) Close() error { return nil }
