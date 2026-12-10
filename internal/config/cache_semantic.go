package config

import (
	"fmt"
	"time"
)

// CacheSemantic configures the semantic response cache (LiteLLM: redis-semantic / qdrant-semantic): a request
// whose prompt is close enough to an earlier one — same cache scope, same model group, same sampling
// parameters — is answered with the earlier response. Strictly opt-in: `enabled` here AND a per-request (or
// per-config default) opt-in; see config.example.yaml.
type CacheSemantic struct {
	Enabled bool `yaml:"enabled"`
	// EmbeddingModel is the gateway model group (mode: embedding) that embeds prompts.
	EmbeddingModel string `yaml:"embedding_model"`
	// SimilarityThreshold is the minimum cosine similarity for a hit, 0 < t <= 1. Default 0.95.
	SimilarityThreshold float64 `yaml:"similarity_threshold"`
	// DefaultOn applies the semantic cache to every eligible request; false (default) only to requests that
	// ask for it with `cache: {"semantic": true}`.
	DefaultOn bool `yaml:"default_on"`
	// Backend: memory (default) | redis (needs general.redis_url).
	Backend string `yaml:"backend"`
	// MaxEntries bounds the entries kept (memory: in total; redis: per scope + model group + parameters
	// partition is MaxScan, see below). Default 10000 (memory).
	MaxEntries int `yaml:"max_entries"`
	// MaxScan bounds the candidates compared per lookup within one partition (the newest ones). Default 1000.
	MaxScan int `yaml:"max_scan"`
	// EmbeddingTimeout bounds the embedding call; on timeout or failure the lookup is a plain miss. Default 2s.
	EmbeddingTimeout Duration `yaml:"embedding_timeout"`
	// MaxPromptChars skips the semantic cache for prompts longer than this (default 8000).
	MaxPromptChars int `yaml:"max_prompt_chars"`
	// TTL of semantic entries; default cache.ttl.
	TTL Duration `yaml:"ttl"`
}

func (c *Config) applyExtDefaults() {
	c.OTel.applyDefaults()
	s := &c.Cache.Semantic
	if s.SimilarityThreshold == 0 {
		s.SimilarityThreshold = 0.95
	}
	if s.Backend == "" {
		s.Backend = "memory"
	}
	if s.MaxEntries == 0 {
		s.MaxEntries = 10000
	}
	if s.MaxScan == 0 {
		s.MaxScan = 1000
	}
	if s.EmbeddingTimeout == 0 {
		s.EmbeddingTimeout = Duration(2 * time.Second)
	}
	if s.MaxPromptChars == 0 {
		s.MaxPromptChars = 8000
	}
	if s.TTL == 0 {
		s.TTL = c.Cache.TTL
	}
}

func (c *Config) validateExt() error {
	if err := c.OTel.validate(); err != nil {
		return err
	}
	s := &c.Cache.Semantic
	if !s.Enabled {
		return nil
	}
	if !c.Cache.Enabled {
		return fmt.Errorf("cache.semantic 需要先启用 cache.enabled")
	}
	if s.EmbeddingModel == "" {
		return fmt.Errorf("cache.semantic.embedding_model 不能为空 (填写网关中一个 mode: embedding 的模型名)")
	}
	if s.SimilarityThreshold <= 0 || s.SimilarityThreshold > 1 {
		return fmt.Errorf("cache.semantic.similarity_threshold 必须在 (0, 1] 之间")
	}
	switch s.Backend {
	case "memory":
	case "redis":
		if c.General.RedisURL == "" {
			return fmt.Errorf("cache.semantic.backend 为 redis 时必须设置 general.redis_url")
		}
	default:
		return fmt.Errorf("cache.semantic.backend 仅支持 memory 或 redis")
	}
	if s.MaxEntries < 1 || s.MaxEntries > 1_000_000 || s.MaxScan < 1 || s.MaxScan > 100_000 {
		return fmt.Errorf("cache.semantic.max_entries 必须在 1 到 1000000 之间, max_scan 在 1 到 100000 之间")
	}
	if s.EmbeddingTimeout < 0 || s.EmbeddingTimeout.D() > 30*time.Second {
		return fmt.Errorf("cache.semantic.embedding_timeout 必须在 0 到 30s 之间")
	}
	return nil
}
