package server

import (
	"context"
	"strconv"
	"time"

	"stllm/internal/cache"
	"stllm/internal/config"
	"stllm/internal/core"
)

// Semantic response cache (see internal/cache/semantic.go for the isolation model). The request path:
//
//  1. exact-cache miss → when the request opted in and is eligible (text-only chat, no tools), embed the final
//     user message through the configured embedding model group (bounded by cache.semantic.embedding_timeout;
//     any failure is a plain miss) and look for the nearest stored prompt in the caller's partition;
//  2. similarity >= threshold and the neighbour's response is still in the exact cache → serve it as a cache
//     hit (X-Stllm-Cache-Type: semantic, X-Stllm-Cache-Similarity, route_info "cache=semantic;similarity=…");
//  3. otherwise remember (partition, vector, exact key) and add it to the index when the request finishes
//     successfully with a cacheable response.

const semanticRouterName = "semantic-cache" // route_info / log alias of the embedding helper call

// semPending is a request's not-yet-indexed semantic cache entry.
type semPending struct {
	partition string
	vec       []float32
	key       string
	ttl       time.Duration
}

// initSemanticCache builds the semantic index (nil when disabled).
func (a *App) initSemanticCache(cfg *config.Config) {
	s := cfg.Cache.Semantic
	if !cfg.Cache.Enabled || !s.Enabled || a.cache == nil {
		return
	}
	if s.Backend == "redis" && a.ext.redis != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		native := cache.VectorCommands(ctx, a.ext.redis)
		cancel()
		a.log.Info("语义缓存使用 Redis 后端 (向量保存在 Redis 列表中, 由网关比较)", "redis_vector_commands", native, "max_scan", s.MaxScan)
		a.sem = cache.NewRedisSemantic(a.ext.redis, "stllm:sem:", s.MaxScan, a.log)
		return
	}
	a.sem = cache.NewMemorySemantic(s.MaxEntries, s.MaxScan)
}

// semanticLookup runs after an exact-cache miss. It returns true when it served the response. exactKey is
// the request's exact-cache key; store says whether this request's response may be cached.
func (st *state) semanticLookup(exactKey string, store bool, ttl time.Duration) bool {
	a := st.a
	if a.sem == nil || exactKey == "" {
		return false
	}
	sc := st.cfg.Cache.Semantic
	if !sc.Enabled || !cache.SemanticOptIn(st.body, sc.DefaultOn) {
		return false
	}
	req, ok := cache.SemanticEligible(st.cacheScope(), st.endpoint, st.group, st.body, sc.MaxPromptChars)
	if !ok {
		return false
	}
	t0 := st.tr.now()
	ctx, cancel := context.WithTimeout(st.r.Context(), sc.EmbeddingTimeout.D())
	vecs, hc, err := a.embedVia(ctx, st.cfg, sc.EmbeddingModel, []string{req.Prompt}, func(d *core.Deployment) bool {
		return notAnthropic(d) && st.regionAdmits(d)
	})
	cancel()
	st.helperRow(hc, core.EndpointEmbeddings, "-sem-emb", semanticRouterName, "prompt_embedding", true)
	if err != nil || len(vecs) != 1 || len(vecs[0]) == 0 {
		a.metrics.SemanticCacheEvent("error")
		st.tr.cache("semantic", t0, false, -1)
		return false // embedding failures and timeouts are plain misses
	}
	threshold := cache.SemanticThreshold(st.body, sc.SimilarityThreshold)
	key, sim, hit := a.sem.Nearest(st.r.Context(), req.Partition, vecs[0], threshold)
	if hit && key != exactKey {
		if data, found := a.cache.Get(st.r.Context(), key); found {
			a.metrics.SemanticCacheEvent("hit")
			st.tr.cache("semantic", t0, true, sim)
			simText := strconv.FormatFloat(sim, 'f', 4, 64)
			st.w.Header().Set("X-Stllm-Cache-Type", "semantic")
			st.w.Header().Set("X-Stllm-Cache-Similarity", simText)
			info := "cache=semantic;similarity=" + simText
			if st.log.RouteInfo != "" {
				info = st.log.RouteInfo + ";" + info
			}
			st.log.RouteInfo = truncate(info, 255)
			st.serveCached(data)
			return true
		}
		a.sem.Remove(st.r.Context(), req.Partition, key) // its response expired or was evicted
	}
	a.metrics.SemanticCacheEvent("miss")
	st.tr.cache("semantic", t0, false, sim)
	if store {
		if ttl <= 0 || ttl > sc.TTL.D() {
			ttl = sc.TTL.D()
		}
		st.sem = &semPending{partition: req.Partition, vec: vecs[0], key: exactKey, ttl: ttl}
	}
	return false
}

// semanticStore indexes the finished request's prompt. Called from finish, after the response went through
// the exact cache's own store path; only successful, non-cached responses are indexed.
func (st *state) semanticStore() {
	p := st.sem
	if p == nil || st.a.sem == nil || st.log.Status != "success" || st.log.CacheHit {
		return
	}
	st.sem = nil
	st.a.sem.Add(context.WithoutCancel(st.r.Context()), p.partition, p.vec, p.key, p.ttl)
}
