package vectordb

import (
	"context"
	"errors"
	"sort"
	"sync"
)

// Memory is an in-process backend: exact cosine search over every document of the scope. It is not a
// supported backend kind (nothing persists, replicas do not share it); tests register it with RegisterKind.
type Memory struct {
	mu   sync.Mutex
	dims int
	docs map[string]Doc
	// Calls counts operations by name, for tests.
	Calls map[string]int
}

// NewMemory returns an empty in-process backend.
func NewMemory(dims int) *Memory {
	return &Memory{dims: dims, docs: map[string]Doc{}, Calls: map[string]int{}}
}

var (
	extraMu    sync.Mutex
	extraKinds = map[string]func(Config) (Backend, error){}
)

// RegisterKind adds a backend kind (tests).
func RegisterKind(kind string, f func(Config) (Backend, error)) {
	extraMu.Lock()
	defer extraMu.Unlock()
	extraKinds[kind] = f
}

// Known reports whether a backend kind is supported (including kinds registered with RegisterKind).
func Known(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return extraKind(kind) != nil
}

func extraKind(kind string) func(Config) (Backend, error) {
	extraMu.Lock()
	defer extraMu.Unlock()
	return extraKinds[kind]
}

func (m *Memory) Kind() string                   { return "memory" }
func (m *Memory) Close() error                   { return nil }
func (m *Memory) Ping(context.Context) error     { m.count("ping"); return nil }
func (m *Memory) Ensure(_ context.Context) error { m.count("ensure"); return nil }

func (m *Memory) count(op string) {
	m.mu.Lock()
	m.Calls[op]++
	m.mu.Unlock()
}

// Len returns the number of documents held.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.docs)
}

// Docs returns a copy of every document (tests).
func (m *Memory) Docs() []Doc {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Doc, 0, len(m.docs))
	for _, d := range m.docs {
		out = append(out, d)
	}
	return out
}

func (m *Memory) Upsert(_ context.Context, docs []Doc) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls["upsert"]++
	for _, d := range docs {
		if len(d.Vector) != m.dims {
			return &Error{Backend: "memory", Msg: "维度不一致"}
		}
		d.Vector = normalize(d.Vector)
		m.docs[d.ID()] = d
	}
	return nil
}

func (m *Memory) Search(_ context.Context, q Query) ([]Hit, error) {
	if q.Scope == "" || q.StoreID == "" {
		return nil, errors.New("vectordb: search without scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls["search"]++
	if len(q.Vector) != m.dims {
		return nil, &Error{Backend: "memory", Msg: "维度不一致"}
	}
	v := normalize(q.Vector)
	var hits []Hit
	for _, d := range m.docs {
		if d.Scope != q.Scope || d.StoreID != q.StoreID || !q.Filter.Match(d.Attributes) {
			continue
		}
		var dot float64
		for i := range v {
			dot += float64(v[i]) * float64(d.Vector[i])
		}
		s := clip01(dot)
		if s < q.MinScore {
			continue
		}
		hits = append(hits, Hit{FileID: d.FileID, Filename: d.Filename, Chunk: d.Chunk, Text: d.Text, Score: s, Attributes: d.Attributes})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].FileID != hits[j].FileID {
			return hits[i].FileID < hits[j].FileID
		}
		return hits[i].Chunk < hits[j].Chunk
	})
	if len(hits) > max(q.TopK, 1) {
		hits = hits[:max(q.TopK, 1)]
	}
	return hits, nil
}

func (m *Memory) Delete(_ context.Context, scope, storeID, fileID string) error {
	if scope == "" || storeID == "" {
		return errors.New("vectordb: delete without scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls["delete"]++
	for id, d := range m.docs {
		if d.Scope == scope && d.StoreID == storeID && (fileID == "" || d.FileID == fileID) {
			delete(m.docs, id)
		}
	}
	return nil
}
