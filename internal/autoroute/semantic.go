package autoroute

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// askCacheEntries bounds the per-router LRU of ask embeddings. With 3072-dimension vectors (the largest
	// common embedding size) one entry is ~12 KiB, so a full cache is ~12 MiB per semantic router.
	askCacheEntries = 1024
	// maxVectorDim rejects absurd vectors before they are stored or compared.
	maxVectorDim = 8192
	// embedBatch is how many utterances go into one embedding call.
	embedBatch = 64
	// routeLoadTimeout bounds one background computation of a router's utterance embeddings.
	routeLoadTimeout = 60 * time.Second
	// routeRetryAfter is how long a failed computation is remembered before it is tried again: while the
	// embedding model is down, requests go straight to the default model instead of each waiting for it.
	routeRetryAfter = 5 * time.Second
)

// routeVectors are the unit-length embeddings of a router's utterances, valid for one embedding signature.
type routeVectors struct {
	sig    string
	dim    int
	routes [][][]float32 // route index -> utterance index -> vector
}

// semanticState is the runtime state of one semantic router. It survives reloads that leave the router's
// definition unchanged (see NewRegistry).
type semanticState struct {
	vecs atomic.Pointer[routeVectors]

	mu       sync.Mutex
	loading  chan struct{} // closed when the running computation ends; nil when none runs
	loadSig  string
	failSig  string
	failedAt time.Time
	failErr  error

	cache *askCache
}

func newSemanticState() *semanticState {
	return &semanticState{cache: newAskCache(askCacheEntries)}
}

// normalize validates an embedding and scales it to unit length, so cosine similarity is a dot product.
func normalize(v []float32) ([]float32, error) {
	if len(v) == 0 || len(v) > maxVectorDim {
		return nil, fmt.Errorf("embedding has %d dimensions", len(v))
	}
	var sum float64
	for _, x := range v {
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("embedding contains a non-finite value")
		}
		sum += f * f
	}
	if sum == 0 || math.IsInf(sum, 0) {
		return nil, errors.New("embedding has zero or infinite length")
	}
	inv := float32(1 / math.Sqrt(sum))
	out := make([]float32, len(v))
	for i, x := range v {
		out[i] = x * inv
	}
	return out, nil
}

func dot(a, b []float32) float64 {
	var s float64
	for i := range a {
		s += float64(a[i]) * float64(b[i])
	}
	return s
}

// match scores the ask against every route: a route's score is its best utterance's cosine similarity;
// the highest-scoring route wins if it reaches its own threshold. best / bestScore describe the top
// route even when it did not pass.
func (rv *routeVectors) match(q []float32, routes []SemanticRoute) (winner int, best int, bestScore float64) {
	winner, best, bestScore = -1, -1, math.Inf(-1)
	winScore := math.Inf(-1)
	for ri, utts := range rv.routes {
		score := math.Inf(-1)
		for _, u := range utts {
			if s := dot(q, u); s > score {
				score = s
			}
		}
		if score > bestScore {
			best, bestScore = ri, score
		}
		if score >= routes[ri].Threshold && score > winScore {
			winner, winScore = ri, score
		}
	}
	return winner, best, bestScore
}

// vectors returns the utterance embeddings for the current embedding signature, computing them once in the
// background. A caller waits for a running computation only as long as its own context allows; the
// computation itself continues, so later requests find the result.
func (m *Marker) vectors(ctx context.Context, d *Deps) (*routeVectors, error) {
	s := m.sem
	if v := s.vecs.Load(); v != nil && v.sig == d.EmbeddingSig {
		return v, nil
	}
	if d.EmbedRoutes == nil {
		return nil, &Error{Class: FailEmbedding, Err: errors.New("no embedding service")}
	}
	s.mu.Lock()
	if v := s.vecs.Load(); v != nil && v.sig == d.EmbeddingSig { // finished between the check above and the lock
		s.mu.Unlock()
		return v, nil
	}
	if s.failSig == d.EmbeddingSig && time.Since(s.failedAt) < routeRetryAfter {
		err := s.failErr
		s.mu.Unlock()
		return nil, err
	}
	if s.loading == nil || s.loadSig != d.EmbeddingSig {
		ch := make(chan struct{})
		s.loading, s.loadSig = ch, d.EmbeddingSig
		go m.loadVectors(ch, d.EmbeddingSig, d.EmbedRoutes)
	}
	ch := s.loading
	s.mu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if v := s.vecs.Load(); v != nil && v.sig == d.EmbeddingSig {
		return v, nil
	}
	s.mu.Lock()
	err := s.failErr
	s.mu.Unlock()
	if err == nil {
		err = &Error{Class: FailEmbedding, Err: errors.New("utterance embeddings unavailable")}
	}
	return nil, err
}

// Warm starts computing a semantic router's utterance embeddings in the background, so that the first
// request does not have to wait for them. It returns at once; d needs EmbedRoutes and EmbeddingSig only.
func (m *Marker) Warm(d *Deps) {
	if m.sem == nil || d == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // do not wait for the result
	_, _ = m.vectors(ctx, d)
}

func (m *Marker) loadVectors(done chan struct{}, sig string, embed func(context.Context, string, []string) ([][]float32, error)) {
	s, cfg := m.sem, m.Semantic
	ctx, cancel := context.WithTimeout(context.Background(), routeLoadTimeout)
	defer cancel()
	rv, err := computeVectors(ctx, cfg, sig, embed)
	s.mu.Lock()
	current := s.loading == done
	if current {
		s.loading = nil
	}
	switch {
	case !current:
		// A computation for a newer embedding signature has replaced this one: its result is obsolete.
	case err != nil:
		s.failSig, s.failedAt, s.failErr = sig, time.Now(), err
	default:
		s.failSig, s.failErr = "", nil
		s.cache.reset() // ask vectors of another embedding deployment are not comparable
		s.vecs.Store(rv)
	}
	s.mu.Unlock()
	close(done)
}

func computeVectors(ctx context.Context, cfg *SemanticConfig, sig string, embed func(context.Context, string, []string) ([][]float32, error)) (rv *routeVectors, err error) {
	defer func() {
		if r := recover(); r != nil { // a faulty dependency must not take the process down from a goroutine
			rv, err = nil, &Error{Class: FailEmbedding, Err: fmt.Errorf("panic: %v", r)}
		}
	}()
	var texts []string
	for _, r := range cfg.Routes {
		for _, u := range r.Utterances {
			texts = append(texts, cutRunes(u, cfg.MaxInputChars))
		}
	}
	all := make([][]float32, 0, len(texts))
	for from := 0; from < len(texts); from += embedBatch {
		to := min(from+embedBatch, len(texts))
		vecs, eerr := embed(ctx, cfg.EmbeddingModel, texts[from:to])
		if eerr != nil {
			return nil, &Error{Class: failClass(eerr, FailEmbedding), Err: eerr}
		}
		if len(vecs) != to-from {
			return nil, &Error{Class: FailBadVectors, Err: fmt.Errorf("embedding call returned %d vectors for %d inputs", len(vecs), to-from)}
		}
		all = append(all, vecs...)
	}
	rv = &routeVectors{sig: sig, routes: make([][][]float32, len(cfg.Routes))}
	i := 0
	for ri, r := range cfg.Routes {
		for range r.Utterances {
			n, nerr := normalize(all[i])
			if nerr != nil {
				return nil, &Error{Class: FailBadVectors, Err: nerr}
			}
			if rv.dim == 0 {
				rv.dim = len(n)
			} else if len(n) != rv.dim {
				return nil, &Error{Class: FailBadVectors, Err: errors.New("utterance embeddings differ in dimension")}
			}
			rv.routes[ri] = append(rv.routes[ri], n)
			i++
		}
	}
	return rv, nil
}

func (m *Marker) routeSemantic(ctx context.Context, in *Input, d *Deps, dec *Decision) {
	cfg := m.Semantic
	text := cutRunes(in.Ask, cfg.MaxInputChars)
	if text == "" {
		dec.Via, dec.Target, dec.Reason = ViaDefault, cfg.DefaultModel, "no_ask"
		return
	}
	fail := func(class string) {
		dec.Via, dec.Target, dec.Degraded = ViaDefault, cfg.DefaultModel, class
		dec.Reason = "semantic_error(" + class + ")"
	}
	if d == nil || d.EmbedAsk == nil {
		fail(FailEmbedding)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	classOf := func(err error, fallback string) string {
		if ctx.Err() != nil {
			return FailTimeout
		}
		return failClass(err, fallback)
	}
	rv, err := m.vectors(ctx, d)
	if err != nil {
		fail(classOf(err, FailEmbedding))
		return
	}
	key := askKey(d.CacheScope, rv.sig, text)
	q, hit := m.sem.cache.get(key)
	if !hit {
		raw, eerr := d.EmbedAsk(ctx, cfg.EmbeddingModel, text)
		if eerr != nil {
			fail(classOf(eerr, FailEmbedding))
			return
		}
		if q, err = normalize(raw); err != nil {
			fail(FailBadVectors)
			return
		}
		if len(q) == rv.dim {
			m.sem.cache.put(key, q)
		}
	}
	if len(q) != rv.dim {
		// The embedding deployment changed under the same signature (or the group mixes models): drop the
		// utterance vectors and recompute them, but not more often than once per retry interval.
		s := m.sem
		s.mu.Lock()
		if s.vecs.CompareAndSwap(rv, nil) {
			s.failSig, s.failedAt = rv.sig, time.Now()
			s.failErr = &Error{Class: FailBadVectors, Err: errors.New("ask and utterance embeddings differ in dimension")}
		}
		s.mu.Unlock()
		fail(FailBadVectors)
		return
	}
	winner, best, score := rv.match(q, cfg.Routes)
	if winner < 0 {
		dec.Via, dec.Target = ViaDefault, cfg.DefaultModel
		dec.Reason = "semantic_no_match"
		if best >= 0 {
			dec.Reason = fmt.Sprintf("semantic_no_match best=%.3f<%.3f", score, cfg.Routes[best].Threshold)
		}
		return
	}
	dec.Via, dec.Target = ViaSemantic, cfg.Routes[winner].Name
	dec.Reason = fmt.Sprintf("score=%.3f>=%.3f", score, cfg.Routes[winner].Threshold)
	if hit {
		dec.Reason += " cached"
	}
}

// ---------------------------------------------------------------- ask embedding cache

type askCacheKey [16]byte

func askKey(scope, sig, text string) askCacheKey {
	h := sha256.New()
	h.Write([]byte(scope))
	h.Write([]byte{0})
	h.Write([]byte(sig))
	h.Write([]byte{0})
	h.Write([]byte(text))
	var k askCacheKey
	copy(k[:], h.Sum(nil))
	return k
}

// askCache is a bounded LRU of normalized ask embeddings.
type askCache struct {
	mu    sync.Mutex
	max   int
	order *list.List // front = most recently used
	items map[askCacheKey]*list.Element
}

type askEntry struct {
	key askCacheKey
	vec []float32
}

func newAskCache(max int) *askCache {
	return &askCache{max: max, order: list.New(), items: make(map[askCacheKey]*list.Element)}
}

func (c *askCache) get(k askCacheKey) ([]float32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[k]; ok {
		c.order.MoveToFront(e)
		return e.Value.(*askEntry).vec, true
	}
	return nil, false
}

func (c *askCache) put(k askCacheKey, v []float32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[k]; ok {
		e.Value.(*askEntry).vec = v
		c.order.MoveToFront(e)
		return
	}
	c.items[k] = c.order.PushFront(&askEntry{key: k, vec: v})
	for c.order.Len() > c.max {
		last := c.order.Back()
		c.order.Remove(last)
		delete(c.items, last.Value.(*askEntry).key)
	}
}

func (c *askCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	c.items = make(map[askCacheKey]*list.Element)
}

func (c *askCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
