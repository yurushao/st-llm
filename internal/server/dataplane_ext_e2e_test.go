package server

import (
	"bytes"
	"math"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// Every priced request carries a cost breakdown in its spend row, on every client format.
func TestCostBreakdownOnSpendRows(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	near := func(a, b float64) bool { return math.Abs(a-b) <= 1e-12*math.Max(1, math.Abs(b)) }

	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "breakdown please"))
	if r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	usage := r.JSON(t)["usage"].(map[string]any)
	pt, ct := usage["prompt_tokens"].(float64), usage["completion_tokens"].(float64)
	// messages (Anthropic client format, USD-priced Anthropic upstream), embeddings, stream
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 32, "messages": []any{map[string]any{"role": "user", "content": "hi"}}}); r.Status != 200 {
		t.Fatalf("messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": "vector"}); r.Status != 200 {
		t.Fatalf("embeddings: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "stream it", "stream", true)); r.Status != 200 {
		t.Fatalf("stream: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("always-fail", "falls back")); r.Status != 200 {
		t.Fatalf("fallback: %d %s", r.Status, r.Body)
	}
	var rows []map[string]any
	eventually(t, "five rows", func() bool {
		rows = h.logs("api_key=" + hash)
		return len(rows) == 5
	})
	for _, row := range rows {
		cb, _ := row["metadata"].(map[string]any)["cost_breakdown"].(map[string]any)
		if cb == nil || row["cost_breakdown"] == nil {
			t.Fatalf("row without a cost breakdown: %v", row)
		}
		sum := cb["input_cost"].(float64) + cb["output_cost"].(float64) + cb["cache_read_cost"].(float64) + cb["cache_creation_cost"].(float64)
		if !near(sum, row["spend"].(float64)) || !near(cb["total_cost"].(float64), row["spend"].(float64)) || cb["currency"] != "CNY" || cb["pricing_source"] != "config" {
			t.Fatalf("components must add up to the row's spend: %v vs %v", cb, row["spend"])
		}
		switch row["model_group"] {
		case "claude":
			// 3 / 15 USD per Mtok at the default 7.2 CNY per USD
			if cb["pricing_currency"] != "USD" || cb["usd_to_cny"].(float64) != 7.2 ||
				!near(cb["input_cost"].(float64), row["prompt_tokens"].(float64)*3/1e6*7.2) || !near(cb["output_cost"].(float64), row["completion_tokens"].(float64)*15/1e6*7.2) {
				t.Fatalf("USD-priced breakdown: %v for %v", cb, row)
			}
		case "embed":
			if cb["output_cost"].(float64) != 0 || !near(cb["input_cost"].(float64), row["prompt_tokens"].(float64)*100/1e6) {
				t.Fatalf("embedding breakdown: %v", cb)
			}
		}
		if row["prompt_tokens"].(float64) == pt && row["completion_tokens"].(float64) == ct && row["stream"] == false && row["model_group"] == "chat-ok" {
			if !near(cb["input_cost"].(float64), pt*1000/1e6) || !near(cb["output_cost"].(float64), ct*2000/1e6) || cb["input_cost_per_mtok"].(float64) != 1000 {
				t.Fatalf("chat breakdown: %v", cb)
			}
		}
	}
	// A request that never reached a deployment has none.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("nope", "x")); r.Status != 400 {
		t.Fatalf("unknown model: %d", r.Status)
	}
	eventually(t, "failure row", func() bool {
		for _, row := range h.logs("api_key=" + hash) {
			if row["status"] == "failure" {
				_, has := row["metadata"].(map[string]any)["cost_breakdown"]
				return !has
			}
		}
		return false
	})
}

// supported_endpoints / mode gating: refused by the gateway before any upstream call, unless a fallback serves it.
func TestSupportedEndpointsGate(t *testing.T) {
	h := newHarness(t, "")
	t.Setenv("OPENAI_API_BASE", h.up.URL+"/v1")
	t.Setenv("GATE_KEY", "gate-key")
	register := func(name, mode string, endpoints []string, enforce any) {
		t.Helper()
		info := map[string]any{"mode": mode, "enforce_supported_endpoints": enforce}
		if endpoints != nil {
			info["supported_endpoints"] = endpoints
		}
		r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": name,
			"litellm_params": map[string]any{"model": "openai/text-embedding-3-small", "api_key": "os.environ/GATE_KEY"}, "model_info": info})
		if r.Status != 200 {
			t.Fatalf("model/new %s: %d %s", name, r.Status, r.Body)
		}
	}
	register("embed-only", "embedding", []string{"/v1/embeddings"}, true)
	register("embed-control", "embedding", nil, false)
	register("embed-listed-not-enforced", "chat", []string{"/v1/embeddings"}, nil)
	register("chat-only", "chat", []string{"/chat/completions", "v1/messages"}, true)

	before := h.mock.Hits("gate-key")
	r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("embed-only", "hi"))
	if r.Status != 400 || !strings.Contains(string(r.Body), "/v1/chat/completions is not supported by model=embed-only. Supported endpoints: /v1/embeddings") {
		t.Fatalf("chat on an embedding-only model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/messages", masterKey, map[string]any{"model": "embed-only", "max_tokens": 8, "messages": []any{map[string]any{"role": "user", "content": "hi"}}}); r.Status != 400 ||
		!strings.Contains(string(r.Body), "/v1/messages is not supported by model=embed-only") {
		t.Fatalf("messages on an embedding-only model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", masterKey, map[string]any{"model": "embed-only", "input": "hi"}); r.Status != 400 || !strings.Contains(string(r.Body), "/v1/responses is not supported") {
		t.Fatalf("responses on an embedding-only model: %d %s", r.Status, r.Body)
	}
	if got := h.mock.Hits("gate-key") - before; got != 0 {
		t.Fatalf("a refused request reached the upstream %d times", got)
	}
	if r := h.do("POST", "/v1/embeddings", masterKey, map[string]any{"model": "embed-only", "input": "x"}); r.Status != 200 {
		t.Fatalf("embeddings on the embedding-only model: %d %s", r.Status, r.Body)
	}
	// A fallback that serves the endpoint answers instead (the caller's own, or a configured one).
	r = h.do("POST", "/v1/chat/completions", masterKey, chatBody("embed-only", "via fallback", "fallbacks", []any{"chat-ok"}))
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" || content(t, r) != "echo: via fallback" {
		t.Fatalf("fallback: %d %s (%s)", r.Status, r.Body, r.Header.Get("X-Stllm-Model-Group"))
	}
	// ...but only a fallback the caller may use.
	limited, _ := h.genKey(map[string]any{"models": []string{"embed-only"}})
	if r := h.do("POST", "/v1/chat/completions", limited, chatBody("embed-only", "x", "fallbacks", []any{"chat-ok"})); r.Status != 400 {
		t.Fatalf("a fallback outside the key's models must not rescue the request: %d %s", r.Status, r.Body)
	}
	// enforce_supported_endpoints: false switches the mode default off (LiteLLM's control case); a list without
	// the flag is informational.
	for _, m := range []string{"embed-control", "embed-listed-not-enforced"} {
		if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody(m, "hi")); r.Status != 200 {
			t.Fatalf("chat on %s: %d %s", m, r.Status, r.Body)
		}
	}
	// The gate is general: an enforced chat-only model refuses embeddings and audio.
	if r := h.do("POST", "/v1/embeddings", masterKey, map[string]any{"model": "chat-only", "input": "x"}); r.Status != 400 ||
		!strings.Contains(string(r.Body), "/v1/embeddings is not supported by model=chat-only. Supported endpoints: /chat/completions, v1/messages") {
		t.Fatalf("embeddings on a chat-only model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/audio/speech", masterKey, map[string]any{"model": "chat-only", "input": "x", "voice": "a"}); r.Status != 400 {
		t.Fatalf("speech on a chat-only model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("chat-only", "hi")); r.Status != 200 {
		t.Fatalf("chat on a chat-only model: %d %s", r.Status, r.Body)
	}
	// Mode defaults from the configuration file: `embed` is mode: embedding with no flag.
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("embed", "hi")); r.Status != 400 || !strings.Contains(string(r.Body), "Supported endpoints: /v1/embeddings") {
		t.Fatalf("chat on a mode: embedding model: %d %s", r.Status, r.Body)
	}
	// An enforce flag without a list is a configuration error, not a silent no-op.
	r = h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "bad", "litellm_params": map[string]any{"model": "openai/x", "api_key": "k"},
		"model_info": map[string]any{"enforce_supported_endpoints": true}})
	if r.Status != 400 {
		t.Fatalf("enforce without a list: %d %s", r.Status, r.Body)
	}
}

// "Which model?" errors read the same on every endpoint, JSON or multipart.
func TestModelErrorsAreConsistent(t *testing.T) {
	h := newHarness(t, "")
	multipartBody := func(model string) ([]byte, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		if model != "" {
			_ = mw.WriteField("model", model)
		}
		fw, _ := mw.CreateFormFile("file", "a.wav")
		_, _ = fw.Write([]byte("RIFF"))
		_ = mw.Close()
		return buf.Bytes(), mw.FormDataContentType()
	}
	missing := func(name string, r resp) {
		t.Helper()
		lower := strings.ToLower(string(r.Body))
		if r.Status != 400 || !strings.Contains(lower, "model is required") || !strings.Contains(lower, "model=none") ||
			!strings.Contains(string(r.Body), "缺少必填参数 model") {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	unknown := func(name string, r resp) {
		t.Helper()
		if r.Status != 400 || !strings.Contains(string(r.Body), "Invalid model name passed in model=nope") || !strings.Contains(string(r.Body), "不存在或未配置") {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	msg := []any{map[string]any{"role": "user", "content": "x"}}
	missing("chat", h.do("POST", "/v1/chat/completions", masterKey, map[string]any{"messages": msg}))
	missing("messages", h.do("POST", "/v1/messages", masterKey, map[string]any{"messages": msg, "max_tokens": 8}))
	missing("embeddings", h.do("POST", "/v1/embeddings", masterKey, map[string]any{"input": "x"}))
	missing("completions", h.do("POST", "/v1/completions", masterKey, map[string]any{"prompt": "x"}))
	missing("images", h.do("POST", "/v1/images/generations", masterKey, map[string]any{"prompt": "x"}))
	missing("speech", h.do("POST", "/v1/audio/speech", masterKey, map[string]any{"input": "x"}))
	missing("responses", h.do("POST", "/v1/responses", masterKey, map[string]any{"input": "x"}))
	body, ct := multipartBody("")
	missing("transcriptions (multipart)", h.do("POST", "/v1/audio/transcriptions", masterKey, body, "Content-Type", ct))
	missing("realtime client secret", h.do("POST", "/v1/realtime/client_secrets", masterKey, map[string]any{}))

	unknown("chat", h.do("POST", "/v1/chat/completions", masterKey, map[string]any{"model": "nope", "messages": msg}))
	unknown("embeddings", h.do("POST", "/v1/embeddings", masterKey, map[string]any{"model": "nope", "input": "x"}))
	unknown("responses", h.do("POST", "/v1/responses", masterKey, map[string]any{"model": "nope", "input": "x"}))
	body, ct = multipartBody("nope")
	unknown("transcriptions (multipart)", h.do("POST", "/v1/audio/transcriptions", masterKey, body, "Content-Type", ct))
	unknown("google-native", h.goog("POST", "/v1beta/models/nope:generateContent", masterKey, gemBody("x")))
}

// general.passthrough_account_resources: who may send a pass-through request that names no model.
func TestPassthroughAccountResourcesOptIn(t *testing.T) {
	get := func(h *harness, path, key string) int {
		return h.do("GET", path, key, nil).Status
	}
	t.Run("admin (default)", func(t *testing.T) {
		h := newCloudHarness(t)
		user, _ := h.genKey(nil)
		if got := get(h, "/openai/v1/files", user); got != http.StatusForbidden {
			t.Fatalf("user key: %d", got)
		}
		if got := get(h, "/openai/v1/files", masterKey); got != 200 {
			t.Fatalf("master key: %d", got)
		}
	})
	t.Run("granted", func(t *testing.T) {
		h := newCloudHarness(t)
		cfg := *h.app.cfg.Load()
		cfg.General.PassthroughAccountResources = "granted"
		h.app.cfg.Store(&cfg)
		plain, _ := h.genKey(nil)
		granted, _ := h.genKey(map[string]any{"metadata": map[string]any{"allowed_passthrough_routes": []any{"/openai/v1/files"}}})
		r := h.do("POST", "/team/new", masterKey, map[string]any{"team_alias": "pt", "metadata": map[string]any{"allowed_passthrough_routes": []any{"/openai_passthrough"}}})
		teamID, _ := r.JSON(t)["team_id"].(string)
		if r.Status != 200 || teamID == "" {
			t.Fatalf("team/new: %d %s", r.Status, r.Body)
		}
		member, _ := h.genKey(map[string]any{"team_id": teamID})
		own, _ := h.genKey(map[string]any{"team_id": teamID, "metadata": map[string]any{"allowed_passthrough_routes": []any{"/openai/v1/batches"}}})
		for _, tc := range []struct {
			name, path, key string
			want            int
		}{
			{"no grant", "/openai/v1/files", plain, 403},
			{"key grant", "/openai/v1/files", granted, 200},
			{"key grant covers sub-paths", "/openai/v1/files/file-abc", granted, 404}, // reaches the mock, which has no such file
			{"key grant is a path prefix, not a string prefix", "/openai/v1/files_other", granted, 403},
			{"key grant does not cover another route", "/openai/v1/batches", granted, 403},
			{"team grant", "/openai_passthrough/v1/files", member, 200},
			{"team grant is for its mount only", "/openai/v1/files", member, 403},
			{"a key's own list replaces the team's", "/openai_passthrough/v1/files", own, 403},
			{"a key's own list", "/openai/v1/batches", own, 200},
		} {
			if got := get(h, tc.path, tc.key); got != tc.want {
				t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
			}
		}
	})
	t.Run("any", func(t *testing.T) {
		h := newCloudHarness(t)
		cfg := *h.app.cfg.Load()
		cfg.General.PassthroughAccountResources = "any"
		h.app.cfg.Store(&cfg)
		user, _ := h.genKey(nil)
		if got := get(h, "/openai/v1/files", user); got != 200 {
			t.Fatalf("user key: %d", got)
		}
		// Still bound to model access: a key that may call no model of the vendor is refused.
		limited, _ := h.genKey(map[string]any{"models": []string{"claude"}})
		if got := get(h, "/openai/v1/files", limited); got == 200 {
			t.Fatalf("a key without access to any OpenAI-format model listed files (%d)", got)
		}
	})
	if passthroughRouteGranted([]string{"/"}, "/openai/v1/files") {
		t.Fatal(`"/" must not grant everything`)
	}
}
