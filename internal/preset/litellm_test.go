package preset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"stllm/internal/core"
)

// Every provider name LiteLLM knows is accounted for: it resolves to the preset the table names, or it is
// listed as unsupported with a reason.
func TestLiteLLMProviderTable(t *testing.T) {
	lf := LiteLLM()
	if len(lf.Source.Commit) != 40 || lf.Source.CommitDate == "" || len(lf.Source.Files) == 0 {
		t.Fatalf("source: %+v", lf.Source)
	}
	if len(lf.Providers) < 240 {
		t.Fatalf("only %d LiteLLM provider names", len(lf.Providers))
	}
	sources := map[string]bool{"enum": true, "openai_compatible": true, "openai_like": true, "prices": true, "endpoints": true}
	seen := map[string]bool{}
	prev := ""
	for _, lp := range lf.Providers {
		if lp.Name == "" || seen[lp.Name] || lp.Name <= prev {
			t.Errorf("%q: empty, duplicate or out of order", lp.Name)
		}
		seen[lp.Name], prev = true, lp.Name
		if len(lp.Sources) == 0 {
			t.Errorf("%s: no source", lp.Name)
		}
		for _, s := range lp.Sources {
			if !sources[s] {
				t.Errorf("%s: source %q", lp.Name, s)
			}
		}
		got, resolves := Lookup(lp.Name)
		switch lp.Status {
		case LiteLLMPreset, LiteLLMNative:
			if !resolves || got.Name != lp.Preset {
				t.Errorf("%s: resolves to %q (%v), the table says %q", lp.Name, got.Name, resolves, lp.Preset)
				continue
			}
			native := got.Adapter != "" || got.Format != core.FormatOpenAI
			if native != (lp.Status == LiteLLMNative) {
				t.Errorf("%s: status %s but preset %s has format %s / adapter %q", lp.Name, lp.Status, got.Name, got.Format, got.Adapter)
			}
			if got.Name == "custom" || got.Name == "custom_anthropic" {
				t.Errorf("%s: a name that resolves to %s is passthrough", lp.Name, got.Name)
			}
		case LiteLLMPassthrough:
			if !resolves || got.Name != "custom" || lp.Preset != "custom" {
				t.Errorf("%s: passthrough must resolve to custom, got %q / table %q", lp.Name, got.Name, lp.Preset)
			}
			if lp.Reason == "" {
				t.Errorf("%s: passthrough without a reason", lp.Name)
			}
		case LiteLLMFeature:
			if lp.Reason == "" || lp.Preset != "" || resolves {
				t.Errorf("%s: a gateway feature needs a reason, no preset and must not resolve as a provider", lp.Name)
			}
		case LiteLLMUnsupported:
			if lp.Reason == "" || lp.Preset != "" {
				t.Errorf("%s: unsupported needs a reason and no preset", lp.Name)
			}
			if resolves && lp.Note == "" { // the name means something else in stllm: the table has to say so
				t.Errorf("%s: unsupported LiteLLM provider resolves to stllm preset %s without a note", lp.Name, got.Name)
			}
		default:
			t.Errorf("%s: status %q", lp.Name, lp.Status)
		}
		if lp.Status != LiteLLMUnsupported && LiteLLMBaseDiffers(lp) && lp.Note == "" {
			t.Errorf("%s: LiteLLM defaults to %s, preset %s to %s: the difference needs a note", lp.Name, lp.LiteLLMBase, got.Name, got.APIBase)
		}
	}
	// A LiteLLM model_list entry builds the same way it is written.
	for name, want := range map[string]string{"together_ai": "together", "fireworks_ai": "fireworks", "perplexity": "perplexity",
		"nvidia_nim": "nvidia_nim", "volcengine": "volcengine", "dashscope": "dashscope", "bedrock": "bedrock", "vertex_ai": "vertex_ai",
		"azure": "azure", "anthropic": "anthropic", "cohere_chat": "cohere", "sagemaker_chat": "sagemaker", "hosted_vllm": "vllm"} {
		if !seen[name] {
			t.Errorf("%s is missing from the table", name)
		}
		if p, ok := Lookup(name); !ok || p.Name != want {
			t.Errorf("%s -> %q, want %q", name, p.Name, want)
		}
	}
}

// With STLLM_LITELLM_SRC pointing at a LiteLLM checkout of the recorded commit, the table is compared with a
// fresh enumeration of the source: a name LiteLLM gained or lost fails the test.
func TestLiteLLMEnumerationMatchesSource(t *testing.T) {
	src := os.Getenv("STLLM_LITELLM_SRC")
	if src == "" {
		t.Skip("STLLM_LITELLM_SRC not set")
	}
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	found := map[string]map[string]bool{}
	add := func(name, source string) {
		if found[name] == nil {
			found[name] = map[string]bool{}
		}
		found[name][source] = true
	}
	quoted := regexp.MustCompile(`"([^"]+)"`)
	block := func(text, start, end string) string {
		i := strings.Index(text, start)
		if i < 0 {
			t.Fatalf("%q not found", start)
		}
		j := strings.Index(text[i:], end)
		if j < 0 {
			t.Fatalf("end of %q not found", start)
		}
		return text[i+len(start) : i+j]
	}
	for _, m := range regexp.MustCompile(`(?m)^\s+[A-Z0-9_]+\s*=\s*"([^"]+)"`).FindAllStringSubmatch(
		block(read("litellm/types/utils.py"), "class LlmProviders(str, Enum):", "\n\n"), -1) {
		add(m[1], "enum")
	}
	for _, m := range quoted.FindAllStringSubmatch(block(read("litellm/constants.py"), "\nopenai_compatible_providers: Final[list[str]] = [", "\n]"), -1) {
		add(m[1], "openai_compatible")
	}
	var like map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read("litellm/llms/openai_like/providers.json")), &like); err != nil {
		t.Fatal(err)
	}
	for name := range like {
		add(name, "openai_like")
	}
	var prices map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read("model_prices_and_context_window.json")), &prices); err != nil {
		t.Fatal(err)
	}
	for _, raw := range prices {
		var e struct {
			Provider string `json:"litellm_provider"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Provider != "" {
			add(e.Provider, "prices")
		}
	}
	var support struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	if err := json.Unmarshal([]byte(read("provider_endpoints_support.json")), &support); err != nil {
		t.Fatal(err)
	}
	for name := range support.Providers {
		add(name, "endpoints")
	}
	lf := LiteLLM()
	for _, x := range lf.Source.Excluded {
		name, _, _ := strings.Cut(x, " — ")
		if found[name] == nil {
			t.Errorf("excluded entry %q is not in the source", name)
		}
		delete(found, name)
	}
	table := map[string]LiteLLMProvider{}
	for _, lp := range lf.Providers {
		table[lp.Name] = lp
		if found[lp.Name] == nil {
			t.Errorf("%s is in the table but not in the LiteLLM source", lp.Name)
		}
	}
	for name, srcs := range found {
		lp, ok := table[name]
		if !ok {
			t.Errorf("LiteLLM provider %q (%v) is not in the table", name, srcs)
			continue
		}
		var want []string
		for s := range srcs {
			want = append(want, s)
		}
		sort.Strings(want)
		got := append([]string(nil), lp.Sources...)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: sources %v, the source tree says %v", name, got, want)
		}
	}
}

const (
	summaryBegin = "<!-- provider-summary:begin (generated: STLLM_UPDATE_README=1 go test ./internal/preset -run TestReadmeProviderSummary) -->"
	summaryEnd   = "<!-- provider-summary:end -->"
)

// The evidence / LiteLLM-coverage summary in README.md is generated: this test fails when it is out of date.
func TestReadmeProviderSummary(t *testing.T) {
	const path = "../../README.md"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("README.md not readable: %v", err)
	}
	doc := string(raw)
	i, j := strings.Index(doc, summaryBegin), strings.Index(doc, summaryEnd)
	if i < 0 || j < i {
		t.Fatal("README.md has no provider-summary markers")
	}
	// The hand-written headline in "功能一览" quotes the same numbers.
	counts, mapped := EvidenceCounts(), 0
	for _, lp := range LiteLLM().Providers {
		if lp.Status == LiteLLMPreset || lp.Status == LiteLLMNative {
			mapped++
		}
	}
	headline := fmt.Sprintf("**%d 个厂商预置**（%d 个带默认地址：%d 个经无效密钥探测确认端点存在且协议相符，%d 个只有官方文档为证；",
		len(All()), len(All())-counts[EvidenceNone], counts[EvidenceProbed], counts[EvidenceDocs]+counts[EvidenceUnverified])
	coverage := fmt.Sprintf("LiteLLM 的 %d 个厂商名逐个有去向（%d 个直接解析到预置", len(LiteLLM().Providers), mapped)
	if !strings.Contains(doc, headline) || !strings.Contains(doc, coverage) {
		t.Errorf("README.md headline is out of date, it should read: %s … %s", headline, coverage)
	}
	want := summaryBegin + "\n" + SummaryMarkdown()
	if doc[i:j] == want {
		return
	}
	if os.Getenv("STLLM_UPDATE_README") != "1" {
		t.Fatal("the provider summary in README.md is out of date: run STLLM_UPDATE_README=1 go test ./internal/preset -run TestReadmeProviderSummary")
	}
	if err := os.WriteFile(path, []byte(doc[:i]+want+doc[j:]), 0o644); err != nil {
		t.Fatal(err)
	}
}
