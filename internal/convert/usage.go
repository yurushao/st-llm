package convert

import "stllm/internal/core"

// oaUsageIn is the tolerant decoding shape of an OpenAI-compatible usage object, including the
// provider dialects the gateway has to understand.
type oaUsageIn struct {
	PromptTokens     num `json:"prompt_tokens"`
	CompletionTokens num `json:"completion_tokens"`
	TotalTokens      num `json:"total_tokens"`
	PromptDetails    *struct {
		CachedTokens num `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionDetails *struct {
		ReasoningTokens num `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
	PromptCacheHitTokens num `json:"prompt_cache_hit_tokens"`     // DeepSeek
	CachedTokens         num `json:"cached_tokens"`               // Moonshot/Kimi (top level)
	CacheReadInput       num `json:"cache_read_input_tokens"`     // LiteLLM-style extension (also emitted by this package)
	CacheCreationInput   num `json:"cache_creation_input_tokens"` // LiteLLM-style extension (also emitted by this package)
}

func (u *oaUsageIn) toCore() core.Usage {
	out := core.Usage{
		PromptTokens:     int64(u.PromptTokens),
		CompletionTokens: int64(u.CompletionTokens),
		CacheWriteTokens: int64(u.CacheCreationInput),
	}
	if u.CompletionTokens == 0 && u.TotalTokens > u.PromptTokens && u.PromptTokens > 0 {
		out.CompletionTokens = int64(u.TotalTokens - u.PromptTokens)
	}
	switch {
	case u.PromptDetails != nil && u.PromptDetails.CachedTokens > 0:
		out.CacheReadTokens = int64(u.PromptDetails.CachedTokens)
	case u.PromptCacheHitTokens > 0:
		out.CacheReadTokens = int64(u.PromptCacheHitTokens)
	case u.CachedTokens > 0:
		out.CacheReadTokens = int64(u.CachedTokens)
	case u.CacheReadInput > 0:
		out.CacheReadTokens = int64(u.CacheReadInput)
	}
	if u.CompletionDetails != nil {
		out.ReasoningTokens = int64(u.CompletionDetails.ReasoningTokens)
	}
	return out
}

// anUsageIn is the decoding shape of an Anthropic usage object. Pointers distinguish "absent" from 0
// because message_delta events only carry some of the fields.
type anUsageIn struct {
	InputTokens   *num `json:"input_tokens"`
	OutputTokens  *num `json:"output_tokens"`
	CacheRead     *num `json:"cache_read_input_tokens"`
	CacheCreation *num `json:"cache_creation_input_tokens"`
}

// anUsageAcc accumulates Anthropic usage across message_start / message_delta events.
type anUsageAcc struct {
	in, out, cacheRead, cacheWrite int64
	seen                           bool
}

func (a *anUsageAcc) add(u *anUsageIn) {
	if u == nil {
		return
	}
	a.seen = true
	// message_delta usage is cumulative; a later 0/absent value never erases what message_start reported.
	if u.InputTokens != nil && *u.InputTokens > 0 {
		a.in = int64(*u.InputTokens)
	}
	if u.OutputTokens != nil && *u.OutputTokens > 0 {
		a.out = int64(*u.OutputTokens)
	}
	if u.CacheRead != nil && *u.CacheRead > 0 {
		a.cacheRead = int64(*u.CacheRead)
	}
	if u.CacheCreation != nil && *u.CacheCreation > 0 {
		a.cacheWrite = int64(*u.CacheCreation)
	}
}

// toCore applies the normalization rule: Anthropic input_tokens EXCLUDES cache tokens,
// core.Usage.PromptTokens INCLUDES them.
func (a *anUsageAcc) toCore() core.Usage {
	return core.Usage{
		PromptTokens:     a.in + a.cacheRead + a.cacheWrite,
		CompletionTokens: a.out,
		CacheReadTokens:  a.cacheRead,
		CacheWriteTokens: a.cacheWrite,
	}
}

// oaUsageOut is the OpenAI usage object this package emits.
type oaUsageOut struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
	PromptDetails    *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details,omitempty"`
	CompletionDetails *struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details,omitempty"`
	// Non-standard (LiteLLM convention) so cache-write billing survives the translation.
	CacheCreationInput int64 `json:"cache_creation_input_tokens,omitempty"`
}

func usageToOpenAI(u core.Usage) *oaUsageOut {
	out := &oaUsageOut{
		PromptTokens:       u.PromptTokens,
		CompletionTokens:   u.CompletionTokens,
		TotalTokens:        u.PromptTokens + u.CompletionTokens,
		CacheCreationInput: u.CacheWriteTokens,
	}
	if u.CacheReadTokens > 0 {
		out.PromptDetails = &struct {
			CachedTokens int64 `json:"cached_tokens"`
		}{u.CacheReadTokens}
	}
	if u.ReasoningTokens > 0 {
		out.CompletionDetails = &struct {
			ReasoningTokens int64 `json:"reasoning_tokens"`
		}{u.ReasoningTokens}
	}
	return out
}

// anUsageOut is the Anthropic usage object this package emits.
type anUsageOut struct {
	InputTokens   int64 `json:"input_tokens"`
	OutputTokens  int64 `json:"output_tokens"`
	CacheCreation int64 `json:"cache_creation_input_tokens"`
	CacheRead     int64 `json:"cache_read_input_tokens"`
}

func usageToAnthropic(u core.Usage) anUsageOut {
	in := u.PromptTokens - u.CacheReadTokens - u.CacheWriteTokens
	if in < 0 {
		in = 0
	}
	return anUsageOut{InputTokens: in, OutputTokens: u.CompletionTokens, CacheCreation: u.CacheWriteTokens, CacheRead: u.CacheReadTokens}
}

// UsageFromOpenAI extracts usage from an OpenAI-compatible chat/completions/embeddings response body.
// ok is false when the body carries no usage object. Embedding responses only populate PromptTokens.
func UsageFromOpenAI(resp []byte) (core.Usage, bool) {
	var body struct {
		Usage *oaUsageIn `json:"usage"`
	}
	if err := lenientUnmarshal(resp, &body); err != nil || body.Usage == nil {
		return core.Usage{}, false
	}
	return body.Usage.toCore(), true
}

// UsageFromAnthropic extracts usage from an Anthropic Messages response body.
func UsageFromAnthropic(resp []byte) (core.Usage, bool) {
	var body struct {
		Usage *anUsageIn `json:"usage"`
	}
	if err := lenientUnmarshal(resp, &body); err != nil || body.Usage == nil {
		return core.Usage{}, false
	}
	var acc anUsageAcc
	acc.add(body.Usage)
	return acc.toCore(), true
}
