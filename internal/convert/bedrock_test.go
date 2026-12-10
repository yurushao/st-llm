package convert

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"stllm/internal/core"
)

func brDecode(t testing.TB, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("bad test JSON: %v\n%s", err, s)
	}
	return m
}

// brNorm round-trips a value through JSON so int64 / json.Number / nested map types compare equal.
func brNorm(t testing.TB, v any) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(toJSON(v)))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return out
}

var (
	brTopLevelKeys = map[string]bool{
		"messages": true, "system": true, "inferenceConfig": true, "toolConfig": true, "guardrailConfig": true,
		"additionalModelRequestFields": true, "additionalModelResponseFieldPaths": true, "promptVariables": true,
		"requestMetadata": true, "performanceConfig": true, "serviceTier": true, "outputConfig": true,
	}
	brToolIDRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64}$`)
)

// brValidateConverse enforces the strictness rules of the Bedrock fake (and of the real API) on a request body.
func brValidateConverse(t testing.TB, body map[string]any) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("invalid Converse request: %s\n%s", fmt.Sprintf(format, args...), toJSON(body))
	}
	for k := range body {
		if !brTopLevelKeys[k] {
			fail("unknown top-level key %q", k)
		}
	}
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) == 0 {
		fail("messages missing or empty")
	}
	hasTool := false
	var prevUses map[string]bool
	for i, rm := range msgs {
		m := rm.(map[string]any)
		want := "user"
		if i%2 == 1 {
			want = "assistant"
		}
		if m["role"] != want {
			fail("message %d has role %v, want %s", i, m["role"], want)
		}
		blocks, _ := m["content"].([]any)
		if len(blocks) == 0 {
			fail("message %d has empty content", i)
		}
		uses := map[string]bool{}
		answered := map[string]bool{}
		real := 0
		seenOther := false
		for _, rb := range blocks {
			b := rb.(map[string]any)
			if len(b) != 1 {
				fail("message %d: content block must have exactly one member: %v", i, b)
			}
			if _, isCache := b["cachePoint"]; !isCache {
				real++
			}
			if txt, isText := b["text"]; isText {
				if s, _ := txt.(string); strings.TrimSpace(s) == "" {
					fail("message %d has a blank text block", i)
				}
			}
			if tu := asMap(b["toolUse"]); tu != nil {
				hasTool = true
				id := str(tu["toolUseId"])
				if m["role"] != "assistant" || !brToolIDRe.MatchString(id) || uses[id] || str(tu["name"]) == "" {
					fail("message %d: bad toolUse %v", i, tu)
				}
				if _, isObj := tu["input"].(map[string]any); !isObj {
					fail("message %d: toolUse input is not an object", i)
				}
				uses[id] = true
			}
			if tr := asMap(b["toolResult"]); tr != nil {
				hasTool = true
				id := str(tr["toolUseId"])
				if m["role"] != "user" || !brToolIDRe.MatchString(id) || !prevUses[id] || answered[id] {
					fail("message %d: toolResult %q does not answer a toolUse of the previous message", i, id)
				}
				if seenOther {
					fail("message %d: toolResult after other content", i)
				}
				answered[id] = true
				if c, _ := tr["content"].([]any); len(c) == 0 {
					fail("message %d: toolResult without content", i)
				}
			} else if _, isCache := b["cachePoint"]; !isCache {
				seenOther = true
			}
			if img := asMap(b["image"]); img != nil {
				switch str(img["format"]) {
				case "png", "jpeg", "gif", "webp":
				default:
					fail("bad image format %v", img["format"])
				}
				if str(asMap(img["source"])["bytes"]) == "" {
					fail("image without bytes")
				}
			}
		}
		if real == 0 {
			fail("message %d has only cache points", i)
		}
		if m["role"] == "user" && i > 0 {
			for id := range prevUses {
				if !answered[id] {
					fail("message %d: toolUse %q of the previous message is unanswered", i, id)
				}
			}
		}
		prevUses = uses
	}
	tc := asMap(body["toolConfig"])
	if hasTool && tc == nil {
		fail("toolUse/toolResult blocks without toolConfig")
	}
	if _, has := body["toolConfig"]; has {
		tools, _ := tc["tools"].([]any)
		if len(tools) == 0 {
			fail("toolConfig.tools empty")
		}
		for _, rt := range tools {
			t := rt.(map[string]any)
			if _, isCache := t["cachePoint"]; isCache {
				continue
			}
			spec := asMap(t["toolSpec"])
			if str(spec["name"]) == "" || asMap(asMap(spec["inputSchema"])["json"]) == nil {
				fail("bad toolSpec %v", t)
			}
		}
	}
	for _, rs := range asSlice(body["system"]) {
		if txt, isText := rs.(map[string]any)["text"]; isText && strings.TrimSpace(str(txt)) == "" {
			fail("blank system text")
		}
	}
	if inf, has := body["inferenceConfig"]; has && len(asMap(inf)) == 0 {
		fail("empty inferenceConfig")
	}
}

const brPNG = "data:image/png;base64,iVBORw0KGgo="

func TestOpenAIToBedrockRequest(t *testing.T) {
	longID := strings.Repeat("x", 80)
	cases := []struct {
		name   string
		model  string
		defMax int
		in     string
		want   string
		errHas string
	}{
		{
			name: "system and params", defMax: 512,
			in: `{"model":"m","stream":true,"n":1,"seed":7,"user":"u","metadata":{"a":"b"},"presence_penalty":0.5,
				"messages":[{"role":"system","content":"be brief"},{"role":"developer","content":[{"type":"text","text":"dev"}]},
				{"role":"user","content":"hi"}],"temperature":0.3,"top_p":0.9,"stop":["END",""," "],"max_tokens":100}`,
			want: `{"system":[{"text":"be brief"},{"text":"dev"}],"messages":[{"role":"user","content":[{"text":"hi"}]}],
				"inferenceConfig":{"maxTokens":100,"temperature":0.3,"topP":0.9,"stopSequences":["END"]}}`,
		},
		{
			name: "default max tokens and max_completion_tokens precedence", defMax: 512,
			in:   `{"messages":[{"role":"user","content":"hi"}],"stop":"X"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"hi"}]}],"inferenceConfig":{"maxTokens":512,"stopSequences":["X"]}}`,
		},
		{
			name: "max_completion_tokens wins",
			in:   `{"messages":[{"role":"user","content":"hi"}],"max_tokens":5,"max_completion_tokens":9}`,
			want: `{"messages":[{"role":"user","content":[{"text":"hi"}]}],"inferenceConfig":{"maxTokens":9}}`,
		},
		{
			name: "no inferenceConfig when empty",
			in:   `{"messages":[{"role":"user","content":"hi"}]}`,
			want: `{"messages":[{"role":"user","content":[{"text":"hi"}]}]}`,
		},
		{
			name: "image, document and cache points",
			in: `{"messages":[{"role":"system","content":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}]},
				{"role":"user","content":[{"type":"text","text":"look","cache_control":{"type":"ephemeral"}},
				{"type":"image_url","image_url":{"url":"` + brPNG + `"}},
				{"type":"image_url","image_url":"data:image/jpg;base64,/9j/4AAQ"},
				{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"Q3 report_v2.pdf"}},
				{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"Q3 report_v2.pdf"}},
				{"type":"file","file":{"file_data":"data:application/octet-stream;base64,YQ==","filename":"notes.md"}}]}]}`,
			want: `{"system":[{"text":"sys"},{"cachePoint":{"type":"default"}}],
				"messages":[{"role":"user","content":[{"text":"look"},{"cachePoint":{"type":"default"}},
				{"image":{"format":"png","source":{"bytes":"iVBORw0KGgo="}}},
				{"image":{"format":"jpeg","source":{"bytes":"/9j/4AAQ"}}},
				{"document":{"format":"pdf","name":"Q3 report-v2","source":{"bytes":"JVBERi0="}}},
				{"document":{"format":"pdf","name":"Q3 report-v2-2","source":{"bytes":"JVBERi0="}}},
				{"document":{"format":"md","name":"notes","source":{"bytes":"YQ=="}}}]}]}`,
		},
		{name: "remote image refused", in: `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/y.png"}}]}]}`, errHas: "data: URL"},
		{name: "unsupported image type", in: `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/tiff;base64,AAAA"}}]}]}`, errHas: "png"},
		{name: "audio refused", in: `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"x","format":"wav"}}]}]}`, errHas: "input_audio"},
		{name: "unsupported file type", in: `{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"data:application/zip;base64,AAAA","filename":"a.zip"}}]}]}`, errHas: "pdf"},
		{name: "system only", in: `{"messages":[{"role":"system","content":"x"}]}`, errHas: "at least one user message"},
		{name: "messages not an array", in: `{"messages":"x"}`, errHas: "messages"},
		{
			name: "tools, tool calls and results",
			in: `{"messages":[{"role":"user","content":"weather?"},
				{"role":"assistant","content":null,"tool_calls":[
					{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"北京\",\"n\":1}"}},
					{"id":"call/2 x","type":"function","function":{"name":"get_time","arguments":""}},
					{"id":"` + longID + `","type":"function","function":{"name":"get_time","arguments":"[1,2]"}}]},
				{"role":"tool","tool_call_id":"call_1","content":"sunny"},
				{"role":"tool","tool_call_id":"call/2 x","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}],"is_error":true},
				{"role":"tool","tool_call_id":"` + longID + `","content":""},
				{"role":"user","content":"thanks"}],
				"tools":[{"type":"function","function":{"name":"get_weather","description":"Weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}},
					{"type":"function","function":{"name":"get_time"},"cache_control":{"type":"ephemeral"}},{"type":"web_search"}],
				"tool_choice":"required","parallel_tool_calls":false}`,
			want: `{"messages":[{"role":"user","content":[{"text":"weather?"}]},
				{"role":"assistant","content":[
					{"toolUse":{"toolUseId":"call_1","name":"get_weather","input":{"city":"北京","n":1}}},
					{"toolUse":{"toolUseId":"call_2_x","name":"get_time","input":{}}},
					{"toolUse":{"toolUseId":"` + brToolID(longID) + `","name":"get_time","input":{"value":[1,2]}}}]},
				{"role":"user","content":[
					{"toolResult":{"toolUseId":"call_1","content":[{"text":"sunny"}]}},
					{"toolResult":{"toolUseId":"call_2_x","content":[{"text":"a\nb"}],"status":"error"}},
					{"toolResult":{"toolUseId":"` + brToolID(longID) + `","content":[{"text":"(no output)"}]}},
					{"text":"thanks"}]}],
				"toolConfig":{"tools":[
					{"toolSpec":{"name":"get_weather","description":"Weather","inputSchema":{"json":{"type":"object","properties":{"city":{"type":"string"}}}}}},
					{"toolSpec":{"name":"get_time","inputSchema":{"json":{"type":"object","properties":{}}}}},
					{"cachePoint":{"type":"default"}}],
					"toolChoice":{"any":{}}}}`,
		},
		{
			name: "tool_choice function and auto",
			in: `{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],
				"tool_choice":{"type":"function","function":{"name":"f"}}}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object"}}}}],"toolChoice":{"tool":{"name":"f"}}}}`,
		},
		{
			name: "tool_choice none drops toolConfig",
			in:   `{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"none"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}]}`,
		},
		{
			name: "tool_choice none keeps tools when the history uses them",
			in: `{"messages":[{"role":"user","content":"x"},{"role":"assistant","tool_calls":[{"id":"c1","function":{"name":"f","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"c1","content":"ok"}],"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"none"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]},{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"f","input":{}}}]},
				{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"ok"}]}}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}}]}}`,
		},
		{
			name: "tool specs synthesized from history",
			in: `{"messages":[{"role":"user","content":"x"},{"role":"assistant","tool_calls":[{"id":"c1","function":{"name":"f","arguments":"{}"}},{"id":"c2","function":{"name":"g","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"c1","content":"ok"},{"role":"tool","tool_call_id":"c2","content":"ok2"}]}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]},
				{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"f","input":{}}},{"toolUse":{"toolUseId":"c2","name":"g","input":{}}}]},
				{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"ok"}]}},{"toolResult":{"toolUseId":"c2","content":[{"text":"ok2"}]}}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}},
					{"toolSpec":{"name":"g","inputSchema":{"json":{"type":"object","properties":{}}}}}]}}`,
		},
		{
			name: "repair: orphan result, unanswered call, results first, leading assistant, empty messages",
			in: `{"messages":[{"role":"assistant","content":"   "},{"role":"assistant","content":"hello"},
				{"role":"tool","tool_call_id":"ghost","content":"stray"},
				{"role":"user","content":""},
				{"role":"assistant","content":"calling","tool_calls":[{"id":"a","function":{"name":"f","arguments":"{}"}},{"function":{"name":"g","arguments":"{}"}}]},
				{"role":"user","content":"before"},{"role":"tool","content":"adopted"},
				{"role":"assistant","content":""}]}`,
			want: `{"messages":[{"role":"user","content":[{"text":"."}]},
				{"role":"assistant","content":[{"text":"hello"}]},
				{"role":"user","content":[{"text":"stray"}]},
				{"role":"assistant","content":[{"text":"calling"},{"toolUse":{"toolUseId":"a","name":"f","input":{}}},{"toolUse":{"toolUseId":"call_auto_1","name":"g","input":{}}}]},
				{"role":"user","content":[{"toolResult":{"toolUseId":"a","content":[{"text":"adopted"}]}},
					{"toolResult":{"toolUseId":"call_auto_1","status":"error","content":[{"text":"(no tool result was provided)"}]}},
					{"text":"before"}]},
				{"role":"assistant","content":[{"text":"."}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}},
					{"toolSpec":{"name":"g","inputSchema":{"json":{"type":"object","properties":{}}}}}]}}`,
		},
		{
			name: "legacy function calling",
			in: `{"messages":[{"role":"user","content":"x"},{"role":"assistant","content":null,"function_call":{"name":"f","arguments":"{\"a\":1}"}},
				{"role":"function","name":"f","content":"done"}]}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]},{"role":"assistant","content":[{"toolUse":{"toolUseId":"call_f","name":"f","input":{"a":1}}}]},
				{"role":"user","content":[{"toolResult":{"toolUseId":"call_f","content":[{"text":"done"}]}}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}}]}}`,
		},
		{
			name: "thinking blocks round trip", model: "us.anthropic.claude-sonnet-4-20250514-v1:0",
			in: `{"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"answer","reasoning_content":"unsigned is dropped",
				"thinking_blocks":[{"type":"thinking","thinking":"let me think","signature":"sig=="},{"type":"thinking","thinking":"no sig"},{"type":"redacted_thinking","data":"REDACTED"}]},
				{"role":"user","content":"more","cache_control":{"type":"ephemeral"}}]}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]},
				{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"let me think","signature":"sig=="}}},{"reasoningContent":{"redactedContent":"REDACTED"}},{"text":"answer"}]},
				{"role":"user","content":[{"text":"more"},{"cachePoint":{"type":"default"}}]}]}`,
		},
		{
			name: "reasoning_effort anthropic", model: "anthropic.claude-3-7-sonnet-20250219-v1:0",
			in: `{"messages":[{"role":"user","content":"x"}],"reasoning_effort":"low","max_tokens":1000,"temperature":0.5,"top_p":0.5,"top_k":5,
				"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"required"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],"inferenceConfig":{"maxTokens":2024},
				"additionalModelRequestFields":{"thinking":{"type":"enabled","budget_tokens":1024}},
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}}],"toolChoice":{"auto":{}}}}`,
		},
		{
			name: "thinking param verbatim and top_k", model: "anthropic.claude-3-7-sonnet-20250219-v1:0",
			in: `{"messages":[{"role":"user","content":"x"}],"thinking":{"type":"disabled"},"reasoning_effort":"high","top_k":5,"top_p":0.5,
				"additionalModelRequestFields":{"top_k":9,"anthropic_beta":["x"]}}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],"inferenceConfig":{"topP":0.5},
				"additionalModelRequestFields":{"thinking":{"type":"disabled"},"top_k":9,"anthropic_beta":["x"]}}`,
		},
		{
			name: "reasoning_effort nova", model: "us.amazon.nova-pro-v1:0",
			in: `{"messages":[{"role":"user","content":"x"}],"reasoning_effort":"xhigh","top_k":3,"temperature":0.2}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],"inferenceConfig":{"temperature":0.2},
				"additionalModelRequestFields":{"reasoningConfig":{"type":"enabled","maxReasoningEffort":"high"},"inferenceConfig":{"topK":3}}}`,
		},
		{
			name: "reasoning_effort other family and none", model: "openai.gpt-oss-120b-1:0",
			in:   `{"messages":[{"role":"user","content":"x"}],"reasoning_effort":"Medium","top_k":3}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],"additionalModelRequestFields":{"reasoning_effort":"medium"}}`,
		},
		{
			name: "reasoning_effort none", model: "anthropic.claude-3-7-sonnet-20250219-v1:0",
			in:   `{"messages":[{"role":"user","content":"x"}],"reasoning_effort":"none"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}]}`,
		},
		{
			name: "json_schema response format",
			in: `{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"person","strict":true,
				"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"json_tool_call","description":"person",
				"inputSchema":{"json":{"type":"object","properties":{"name":{"type":"string"}}}}}}],"toolChoice":{"tool":{"name":"json_tool_call"}}}}`,
		},
		{
			name: "json_schema ignored when tools exist; json_object dropped",
			in: `{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"p","schema":{"type":"object"}}},
				"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"auto"}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],
				"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"type":"object","properties":{}}}}}],"toolChoice":{"auto":{}}}}`,
		},
		{
			name: "passthrough fields",
			in: `{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_object"},
				"guardrailConfig":{"guardrailIdentifier":"g1","guardrailVersion":"1","trace":"enabled"},
				"additionalModelResponseFieldPaths":["/stop_sequence"],"performanceConfig":{"latency":"optimized"},"serviceTier":{"type":"flex"},
				"requestMetadata":{"k":"v"},"promptVariables":{"a":{"text":"b"}},"outputConfig":{"x":1}}`,
			want: `{"messages":[{"role":"user","content":[{"text":"x"}]}],
				"guardrailConfig":{"guardrailIdentifier":"g1","guardrailVersion":"1","trace":"enabled"},
				"additionalModelResponseFieldPaths":["/stop_sequence"],"performanceConfig":{"latency":"optimized"},"serviceTier":{"type":"flex"},
				"requestMetadata":{"k":"v"},"promptVariables":{"a":{"text":"b"}}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := brDecode(t, tc.in)
			snapshot := string(toJSON(in))
			got, err := OpenAIToBedrockRequest(in, tc.model, tc.defMax)
			if string(toJSON(in)) != snapshot {
				t.Fatal("input was mutated")
			}
			if tc.errHas != "" {
				var ce *core.Error
				if err == nil || !errors.As(err, &ce) || ce.Status != 400 || !strings.Contains(err.Error(), tc.errHas) {
					t.Fatalf("want 400 containing %q, got %v", tc.errHas, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			brValidateConverse(t, got)
			if want := brNorm(t, brDecode(t, tc.want)); !reflect.DeepEqual(brNorm(t, got), want) {
				t.Fatalf("mismatch\n got: %s\nwant: %s", toJSON(got), toJSON(want))
			}
		})
	}
}

func TestBrToolID(t *testing.T) {
	long := strings.Repeat("a/b", 40)
	for _, id := range []string{"", "ok-1.2:3", "has space", "中文", long, strings.Repeat("z", 64), strings.Repeat("z", 65)} {
		got := brToolID(id)
		if !brToolIDRe.MatchString(got) {
			t.Errorf("brToolID(%q) = %q does not match", id, got)
		}
		if got != brToolID(id) {
			t.Errorf("not deterministic for %q", id)
		}
	}
	if brToolID("ok-1.2:3") != "ok-1.2:3" {
		t.Error("valid id changed")
	}
	if brToolID(long) == brToolID(long+"x") {
		t.Error("long ids collide")
	}
}

// TestOpenAIToBedrockRequestRandom builds random OpenAI conversations (any role order, empty contents, stray
// and missing tool results) and checks every conversion is a structurally valid Converse request.
func TestOpenAIToBedrockRequestRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(20261210))
	texts := []any{"", " ", "hello", "你好", nil, []any{}, []any{map[string]any{"type": "text", "text": "part"}},
		[]any{map[string]any{"type": "text", "text": ""}, map[string]any{"type": "image_url", "image_url": map[string]any{"url": brPNG}}},
		[]any{nil, "raw", json.Number("3")}}
	ids := []any{"c1", "c2", "weird id!", "", nil, strings.Repeat("L", 90), "c1"}
	names := []string{"f", "g", ""}
	for iter := 0; iter < 3000; iter++ {
		n := rng.Intn(9)
		msgs := make([]any, 0, n)
		for i := 0; i < n; i++ {
			m := map[string]any{"content": texts[rng.Intn(len(texts))]}
			switch rng.Intn(6) {
			case 0:
				m["role"] = "system"
			case 1, 2:
				m["role"] = "user"
			case 3:
				m["role"] = "assistant"
				if rng.Intn(2) == 0 {
					var calls []any
					for k := rng.Intn(4); k > 0; k-- {
						calls = append(calls, map[string]any{"id": ids[rng.Intn(len(ids))], "type": "function",
							"function": map[string]any{"name": names[rng.Intn(len(names))], "arguments": []any{"{}", "", "x", `{"a":1}`, "3"}[rng.Intn(5)]}})
					}
					m["tool_calls"] = calls
				}
				if rng.Intn(4) == 0 {
					m["thinking_blocks"] = []any{map[string]any{"type": "thinking", "thinking": "t", "signature": "s"}}
				}
			case 4:
				m["role"] = "tool"
				m["tool_call_id"] = ids[rng.Intn(len(ids))]
			case 5:
				m["role"] = []any{"function", "weird", nil}[rng.Intn(3)]
				m["name"] = "f"
			}
			if rng.Intn(8) == 0 {
				m["cache_control"] = map[string]any{"type": "ephemeral"}
			}
			msgs = append(msgs, m)
		}
		body := map[string]any{"messages": msgs}
		if rng.Intn(3) == 0 {
			body["tools"] = []any{map[string]any{"type": "function", "function": map[string]any{"name": "f"}}}
			body["tool_choice"] = []any{"auto", "none", "required", map[string]any{"type": "function", "function": map[string]any{"name": "f"}}}[rng.Intn(4)]
		}
		if rng.Intn(5) == 0 {
			body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "s", "schema": map[string]any{"type": "object"}}}
		}
		if rng.Intn(5) == 0 {
			body["reasoning_effort"] = "low"
		}
		snapshot := string(toJSON(body))
		out, err := OpenAIToBedrockRequest(body, []string{"anthropic.claude-3", "amazon.nova-lite-v1:0", "meta.llama"}[rng.Intn(3)], rng.Intn(2)*100)
		if string(toJSON(body)) != snapshot {
			t.Fatalf("input mutated: %s", snapshot)
		}
		if err != nil {
			var ce *core.Error
			if !errors.As(err, &ce) || ce.Status != 400 {
				t.Fatalf("unexpected error %v for %s", err, snapshot)
			}
			continue
		}
		brValidateConverse(t, out)
	}
}

func TestBedrockToOpenAIResponse(t *testing.T) {
	msgOf := func(t *testing.T, raw []byte) (map[string]any, map[string]any) {
		t.Helper()
		m := brDecode(t, string(raw))
		choice := m["choices"].([]any)[0].(map[string]any)
		return m, choice
	}
	t.Run("text and usage with cache", func(t *testing.T) {
		out, err := BedrockToOpenAIResponse([]byte(`{"output":{"message":{"role":"assistant","content":[{"text":"Hello"},{"text":" world"}]}},
			"stopReason":"end_turn","usage":{"inputTokens":10,"outputTokens":5,"totalTokens":15,"cacheReadInputTokens":100,"cacheWriteInputTokens":20},"metrics":{"latencyMs":12}}`), "m1")
		if err != nil {
			t.Fatal(err)
		}
		m, choice := msgOf(t, out)
		if m["model"] != "m1" || m["object"] != "chat.completion" || !strings.HasPrefix(str(m["id"]), "chatcmpl-") {
			t.Fatalf("envelope: %s", out)
		}
		if choice["finish_reason"] != "stop" || asMap(choice["message"])["content"] != "Hello world" {
			t.Fatalf("choice: %s", out)
		}
		u, ok := UsageFromOpenAI(out)
		if !ok || u != (core.Usage{PromptTokens: 130, CompletionTokens: 5, CacheReadTokens: 100, CacheWriteTokens: 20}) {
			t.Fatalf("usage: %+v", u)
		}
		if bu, _ := UsageFromBedrock([]byte(`{"usage":{"inputTokens":10,"outputTokens":5,"cacheReadInputTokens":100,"cacheWriteInputTokens":20}}`)); bu != u {
			t.Fatalf("UsageFromBedrock: %+v", bu)
		}
		if _, ok := UsageFromBedrock([]byte(`{"output":{}}`)); ok {
			t.Fatal("usage reported for a body without usage")
		}
	})
	t.Run("tools and reasoning round trip", func(t *testing.T) {
		out, err := BedrockToOpenAIResponse([]byte(`{"output":{"message":{"role":"assistant","content":[
			{"reasoningContent":{"reasoningText":{"text":"thinking...","signature":"SIG"}}},{"reasoningContent":{"redactedContent":"RED"}},
			{"text":"I will call"},{"toolUse":{"toolUseId":"tooluse_1","name":"get_weather","input":{"city":"北京","n":1.5}}},
			{"toolUse":{"toolUseId":"tooluse_2","name":"noargs","input":{}}}]}},"stopReason":"tool_use","usage":{"inputTokens":3,"outputTokens":4}}`), "m")
		if err != nil {
			t.Fatal(err)
		}
		_, choice := msgOf(t, out)
		msg := asMap(choice["message"])
		if choice["finish_reason"] != "tool_calls" || msg["content"] != "I will call" || msg["reasoning_content"] != "thinking..." {
			t.Fatalf("message: %s", out)
		}
		calls := msg["tool_calls"].([]any)
		c0 := calls[0].(map[string]any)
		if len(calls) != 2 || c0["id"] != "tooluse_1" || asMap(c0["function"])["arguments"] != `{"city":"北京","n":1.5}` ||
			asMap(calls[1].(map[string]any)["function"])["arguments"] != "{}" {
			t.Fatalf("tool calls: %s", out)
		}
		// Feed the assistant message back: signature, redacted block and tool ids survive.
		next := map[string]any{"messages": []any{
			map[string]any{"role": "user", "content": "q"}, msg,
			map[string]any{"role": "tool", "tool_call_id": "tooluse_1", "content": "sunny"},
			map[string]any{"role": "tool", "tool_call_id": "tooluse_2", "content": "ok"},
		}}
		req, err := OpenAIToBedrockRequest(next, "anthropic.claude", 0)
		if err != nil {
			t.Fatal(err)
		}
		brValidateConverse(t, req)
		want := brNorm(t, brDecode(t, `{"c":[{"reasoningContent":{"reasoningText":{"text":"thinking...","signature":"SIG"}}},{"reasoningContent":{"redactedContent":"RED"}},
			{"text":"I will call"},{"toolUse":{"toolUseId":"tooluse_1","name":"get_weather","input":{"city":"北京","n":1.5}}},
			{"toolUse":{"toolUseId":"tooluse_2","name":"noargs","input":{}}}]}`)["c"])
		if got := brNorm(t, req["messages"].([]any)[1].(map[string]any)["content"]); !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip\n got: %s\nwant: %s", toJSON(got), toJSON(want))
		}
	})
	t.Run("stop reasons", func(t *testing.T) {
		for stop, want := range map[string]string{
			"end_turn": "stop", "stop_sequence": "stop", "tool_use": "tool_calls", "max_tokens": "length",
			"model_context_window_exceeded": "length", "guardrail_intervened": "content_filter", "content_filtered": "content_filter",
			"malformed_model_output": "stop", "malformed_tool_use": "stop", "something_new": "stop", "": "stop",
		} {
			out, err := BedrockToOpenAIResponse([]byte(`{"output":{"message":{"role":"assistant","content":[{"text":"x"}]}},"stopReason":"`+stop+`"}`), "m")
			if err != nil {
				t.Fatal(err)
			}
			if _, choice := msgOf(t, out); choice["finish_reason"] != want {
				t.Errorf("stopReason %q → %v, want %s", stop, choice["finish_reason"], want)
			}
		}
	})
	t.Run("json_tool_call unwrapped", func(t *testing.T) {
		out, err := BedrockToOpenAIResponse([]byte(`{"output":{"message":{"role":"assistant","content":[
			{"toolUse":{"toolUseId":"t1","name":"json_tool_call","input":{"name":"Ada","age":36}}}]}},"stopReason":"tool_use"}`), "m")
		if err != nil {
			t.Fatal(err)
		}
		_, choice := msgOf(t, out)
		msg := asMap(choice["message"])
		if choice["finish_reason"] != "stop" || msg["tool_calls"] != nil {
			t.Fatalf("not unwrapped: %s", out)
		}
		if got := brDecode(t, str(msg["content"])); got["name"] != "Ada" || got["age"] != json.Number("36") {
			t.Fatalf("content: %v", msg["content"])
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"output":{}}`, `[]`, `not json`, `{"output":{"message":"x"}}`} {
			var ce *core.Error
			if _, err := BedrockToOpenAIResponse([]byte(body), "m"); !errors.As(err, &ce) || ce.Status != 502 || !ce.Upstream {
				t.Errorf("%s: want upstream 502, got %v", body, err)
			}
		}
		var ce *core.Error
		_, err := BedrockToOpenAIResponse([]byte(`{"message":"Too many requests","__type":"ThrottlingException: rate_limit"}`), "m")
		if !errors.As(err, &ce) || ce.Status != 429 || !strings.Contains(ce.Message, "Too many requests") {
			t.Fatalf("in-band error: %v", err)
		}
	})
}

type brFailingStream struct {
	events []core.StreamEvent
	err    error
	closed bool
}

func (s *brFailingStream) Recv() (core.StreamEvent, error) {
	if len(s.events) == 0 {
		return core.StreamEvent{}, s.err
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev, nil
}

func (s *brFailingStream) Close() error { s.closed = true; return nil }

func brEvents(pairs ...string) []core.StreamEvent {
	out := make([]core.StreamEvent, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, core.StreamEvent{Event: pairs[i], Data: []byte(pairs[i+1])})
	}
	return out
}

// brAssemble drains an OpenAI chunk stream into the equivalent non-stream message.
type brAssembled struct {
	msg     map[string]any
	finish  string
	usage   *core.Usage
	chunks  int
	ids     map[string]bool
	lastErr error
}

func brAssemble(t testing.TB, s core.Stream) brAssembled {
	t.Helper()
	a := brAssembled{msg: map[string]any{"role": "assistant"}, ids: map[string]bool{}}
	var content, reasoning strings.Builder
	var calls []map[string]any
	var blocks []any
	usageSeen := false
	for {
		ev, err := s.Recv()
		if err != nil {
			a.lastErr = err
			break
		}
		a.chunks++
		if !json.Valid(ev.Data) || ev.Event != "" {
			t.Fatalf("bad chunk: %q %s", ev.Event, ev.Data)
		}
		c := brDecode(t, string(ev.Data))
		a.ids[str(c["id"])] = true
		if c["object"] != "chat.completion.chunk" {
			t.Fatalf("object: %s", ev.Data)
		}
		choices := c["choices"].([]any)
		if len(choices) == 0 {
			if usageSeen || a.finish == "" {
				t.Fatalf("usage chunk out of order: %s", ev.Data)
			}
			usageSeen = true
			u, _ := UsageFromOpenAI(ev.Data)
			a.usage = &u
			continue
		}
		if usageSeen {
			t.Fatal("content after the usage chunk")
		}
		ch := choices[0].(map[string]any)
		d := asMap(ch["delta"])
		content.WriteString(str(d["content"]))
		reasoning.WriteString(str(d["reasoning_content"]))
		blocks = append(blocks, asSlice(d["thinking_blocks"])...)
		for _, rc := range asSlice(d["tool_calls"]) {
			tc := rc.(map[string]any)
			idx, _ := toInt(tc["index"])
			for int(idx) >= len(calls) {
				calls = append(calls, map[string]any{"type": "function", "function": map[string]any{"arguments": ""}})
			}
			cur := calls[idx]
			fn := cur["function"].(map[string]any)
			if id := str(tc["id"]); id != "" {
				cur["id"] = id
			}
			f := asMap(tc["function"])
			if n := str(f["name"]); n != "" {
				fn["name"] = n
			}
			fn["arguments"] = str(fn["arguments"]) + str(f["arguments"])
		}
		if fr := str(ch["finish_reason"]); fr != "" {
			a.finish = fr
		}
	}
	if content.Len() > 0 || len(calls) == 0 {
		a.msg["content"] = content.String()
	} else {
		a.msg["content"] = nil
	}
	if reasoning.Len() > 0 {
		a.msg["reasoning_content"] = reasoning.String()
	}
	if len(blocks) > 0 {
		a.msg["thinking_blocks"] = blocks
	}
	if len(calls) > 0 {
		list := make([]any, len(calls))
		for i, c := range calls {
			list[i] = c
		}
		a.msg["tool_calls"] = list
	}
	return a
}

func TestBedrockToOpenAIStream(t *testing.T) {
	usage := `{"usage":{"inputTokens":7,"outputTokens":9,"totalTokens":16,"cacheReadInputTokens":3},"metrics":{"latencyMs":5}}`
	cases := []struct {
		name     string
		events   []core.StreamEvent
		response string // the equivalent non-stream Converse response
	}{
		{
			name: "text",
			events: brEvents("messageStart", `{"role":"assistant"}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"Hel"}}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"lo 你好"}}`,
				"contentBlockStop", `{"contentBlockIndex":0}`,
				"messageStop", `{"stopReason":"end_turn"}`, "metadata", usage),
			response: `{"output":{"message":{"role":"assistant","content":[{"text":"Hello 你好"}]}},"stopReason":"end_turn",` + usage[1:],
		},
		{
			name: "text then two tool calls in fragments",
			events: brEvents("messageStart", `{"role":"assistant"}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"checking"}}`,
				"contentBlockStop", `{"contentBlockIndex":0}`,
				"contentBlockStart", `{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"tooluse_a","name":"get_weather"}}}`,
				"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"city\":"}}}`,
				"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"\"北京\"}"}}}`,
				"contentBlockStop", `{"contentBlockIndex":1}`,
				"contentBlockStart", `{"contentBlockIndex":2,"start":{"toolUse":{"toolUseId":"tooluse_b","name":"noargs"}}}`,
				"contentBlockStop", `{"contentBlockIndex":2}`,
				"messageStop", `{"stopReason":"tool_use"}`, "metadata", usage),
			response: `{"output":{"message":{"role":"assistant","content":[{"text":"checking"},
				{"toolUse":{"toolUseId":"tooluse_a","name":"get_weather","input":{"city":"北京"}}},
				{"toolUse":{"toolUseId":"tooluse_b","name":"noargs","input":{}}}]}},"stopReason":"tool_use",` + usage[1:],
		},
		{
			name: "reasoning then text, metadata before messageStop, wrapped payloads, noise",
			events: brEvents(
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"reasoningContent":{"text":"step 1 "}}}`,
				"contentBlockDelta", `{"contentBlockDelta":{"contentBlockIndex":0,"delta":{"reasoningContent":{"text":"step 2"}}}}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"reasoningContent":{"signature":"SIG=="}}}`,
				"contentBlockStop", `{"contentBlockIndex":0}`,
				"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"reasoningContent":{"redactedContent":"RED"}}}`,
				"somethingNew", `{"x":1}`, "contentBlockDelta", `[1,2]`, "contentBlockDelta", `{"delta":7}`,
				"contentBlockDelta", `{"contentBlockIndex":2,"delta":{"text":"answer"}}`,
				"metadata", usage, "messageStop", `{"stopReason":"max_tokens"}`),
			response: `{"output":{"message":{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"step 1 step 2","signature":"SIG=="}}},
				{"reasoningContent":{"redactedContent":"RED"}},{"text":"answer"}]}},"stopReason":"max_tokens",` + usage[1:],
		},
		{
			name: "guardrail stop",
			events: brEvents("messageStart", `{"role":"assistant"}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"Sorry, blocked."}}`,
				"messageStop", `{"stopReason":"guardrail_intervened"}`, "metadata", usage),
			response: `{"output":{"message":{"role":"assistant","content":[{"text":"Sorry, blocked."}]}},"stopReason":"guardrail_intervened",` + usage[1:],
		},
		{
			name: "json_tool_call streamed as content",
			events: brEvents("messageStart", `{"role":"assistant"}`,
				"contentBlockStart", `{"contentBlockIndex":0,"start":{"toolUse":{"toolUseId":"t","name":"json_tool_call"}}}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"toolUse":{"input":"{\"name\":"}}}`,
				"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"toolUse":{"input":"\"Ada\"}"}}}`,
				"contentBlockStop", `{"contentBlockIndex":0}`,
				"messageStop", `{"stopReason":"tool_use"}`, "metadata", usage),
			response: `{"output":{"message":{"role":"assistant","content":[{"toolUse":{"toolUseId":"t","name":"json_tool_call","input":{"name":"Ada"}}}]}},"stopReason":"tool_use",` + usage[1:],
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := &brFailingStream{events: tc.events, err: io.EOF}
			s := BedrockToOpenAIStream(src, "m", true)
			got := brAssemble(t, s)
			if got.lastErr != io.EOF {
				t.Fatalf("stream error: %v", got.lastErr)
			}
			if _, err := s.Recv(); err != io.EOF {
				t.Fatalf("EOF not sticky: %v", err)
			}
			if len(got.ids) != 1 {
				t.Fatalf("chunk ids not stable: %v", got.ids)
			}
			raw, err := BedrockToOpenAIResponse([]byte(tc.response), "m")
			if err != nil {
				t.Fatal(err)
			}
			full := brDecode(t, string(raw))
			choice := full["choices"].([]any)[0].(map[string]any)
			if want := brNorm(t, choice["message"]); !reflect.DeepEqual(brNorm(t, got.msg), want) {
				t.Fatalf("message mismatch\n got: %s\nwant: %s", toJSON(got.msg), toJSON(want))
			}
			if got.finish != choice["finish_reason"] {
				t.Fatalf("finish %q, want %v", got.finish, choice["finish_reason"])
			}
			wantUsage, _ := UsageFromOpenAI(raw)
			if got.usage == nil || *got.usage != wantUsage {
				t.Fatalf("usage %+v, want %+v", got.usage, wantUsage)
			}
			_ = s.Close()
			if !src.closed {
				t.Fatal("Close did not close the source")
			}

			// Without includeUsage no usage-only chunk is emitted.
			quiet := brAssemble(t, BedrockToOpenAIStream(&brFailingStream{events: tc.events, err: io.EOF}, "m", false))
			if quiet.usage != nil || quiet.chunks != got.chunks-1 {
				t.Fatalf("includeUsage=false: usage=%v chunks=%d (with usage %d)", quiet.usage, quiet.chunks, got.chunks)
			}
		})
	}

	t.Run("first chunk carries the role", func(t *testing.T) {
		s := BedrockToOpenAIStream(NewSliceStream(brEvents("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"x"}}`)), "m", true)
		ev, err := s.Recv()
		if err != nil || !strings.Contains(string(ev.Data), `"role":"assistant"`) || !strings.Contains(string(ev.Data), `"content":""`) {
			t.Fatalf("first chunk: %s %v", ev.Data, err)
		}
	})
	t.Run("error mid-stream is returned as is and sticky", func(t *testing.T) {
		boom := core.NewError(429, core.CodeRateLimited, "throttlingException")
		boom.Upstream = true
		s := BedrockToOpenAIStream(&brFailingStream{events: brEvents("messageStart", `{"role":"assistant"}`,
			"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"par"}}`), err: boom}, "m", true)
		got := brAssemble(t, s)
		if got.lastErr != error(boom) || got.msg["content"] != "par" || got.finish != "" || got.usage != nil {
			t.Fatalf("got %+v", got)
		}
		if _, err := s.Recv(); err != error(boom) {
			t.Fatalf("error not sticky: %v", err)
		}
	})
	t.Run("stream ending without messageStop", func(t *testing.T) {
		got := brAssemble(t, BedrockToOpenAIStream(NewSliceStream(brEvents("messageStart", `{}`,
			"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"cut"}}`)), "m", true))
		if got.lastErr != io.EOF || got.finish != "" || got.chunks != 2 {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("empty stream", func(t *testing.T) {
		if _, err := BedrockToOpenAIStream(NewSliceStream(nil), "m", true).Recv(); err != io.EOF {
			t.Fatalf("want EOF, got %v", err)
		}
	})
}

func TestBedrockEmbeddings(t *testing.T) {
	t.Run("titan v2", func(t *testing.T) {
		bodies, err := BedrockEmbedRequests(brDecode(t, `{"model":"x","input":["a","b"],"dimensions":256,"normalize":false,"encoding_format":"float"}`), "us.amazon.titan-embed-text-v2:0")
		if err != nil || len(bodies) != 2 {
			t.Fatalf("%v %d", err, len(bodies))
		}
		if string(bodies[0]) != `{"dimensions":256,"inputText":"a","normalize":false}` || string(bodies[1]) != `{"dimensions":256,"inputText":"b","normalize":false}` {
			t.Fatalf("bodies: %s %s", bodies[0], bodies[1])
		}
		out, err := BedrockEmbedResponse("titan", [][]byte{
			[]byte(`{"embedding":[0.5,-1],"inputTextTokenCount":3,"embeddingsByType":{"float":[0.5,-1]}}`),
			[]byte(`{"embeddingsByType":{"float":[0.25,2]},"inputTextTokenCount":4}`)}, 99, false)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"data":[{"embedding":[0.5,-1],"index":0,"object":"embedding"},{"embedding":[0.25,2],"index":1,"object":"embedding"}],"model":"titan","object":"list","usage":{"prompt_tokens":7,"total_tokens":7}}`
		if string(out) != want {
			t.Fatalf("got %s", out)
		}
		if u, ok := UsageFromOpenAI(out); !ok || u.PromptTokens != 7 {
			t.Fatalf("usage %+v", u)
		}
	})
	t.Run("titan v1 and image", func(t *testing.T) {
		bodies, err := BedrockEmbedRequests(brDecode(t, `{"input":"solo","dimensions":256}`), "amazon.titan-embed-text-v1")
		if err != nil || len(bodies) != 1 || string(bodies[0]) != `{"inputText":"solo"}` {
			t.Fatalf("%v %s", err, bodies)
		}
		bodies, err = BedrockEmbedRequests(brDecode(t, `{"input":"solo","dimensions":384}`), "amazon.titan-embed-image-v1")
		if err != nil || string(bodies[0]) != `{"embeddingConfig":{"outputEmbeddingLength":384},"inputText":"solo"}` {
			t.Fatalf("%v %s", err, bodies)
		}
	})
	t.Run("cohere", func(t *testing.T) {
		arn := "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.cohere.embed-multilingual-v3"
		bodies, err := BedrockEmbedRequests(brDecode(t, `{"input":["a","b"],"input_type":"search_query","truncate":"END","embedding_types":["float"],"dimensions":8}`), arn)
		if err != nil || len(bodies) != 1 {
			t.Fatalf("%v %d", err, len(bodies))
		}
		if string(bodies[0]) != `{"embedding_types":["float"],"input_type":"search_query","texts":["a","b"],"truncate":"END"}` {
			t.Fatalf("body: %s", bodies[0])
		}
		bodies, _ = BedrockEmbedRequests(brDecode(t, `{"input":"a","dimensions":8}`), "cohere.embed-v4:0")
		if string(bodies[0]) != `{"input_type":"search_document","output_dimension":8,"texts":["a"]}` {
			t.Fatalf("v4 body: %s", bodies[0])
		}
		for _, resp := range []string{`{"embeddings":[[1,2],[3,4]],"id":"x","response_type":"embeddings_floats","texts":["a","b"]}`,
			`{"embeddings":{"float":[[1,2],[3,4]]},"id":"x"}`} {
			out, err := BedrockEmbedResponse("c", [][]byte{[]byte(resp)}, 11, false)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != `{"data":[{"embedding":[1,2],"index":0,"object":"embedding"},{"embedding":[3,4],"index":1,"object":"embedding"}],"model":"c","object":"list","usage":{"prompt_tokens":11,"total_tokens":11}}` {
				t.Fatalf("got %s", out)
			}
		}
		out, _ := BedrockEmbedResponse("c", [][]byte{[]byte(`{"embeddings":[[1,2]]}`)}, 0, false)
		if _, ok := UsageFromOpenAI(out); ok {
			t.Fatalf("usage must be omitted without a token count: %s", out)
		}
		many := make([]any, 97)
		for i := range many {
			many[i] = "t"
		}
		if _, err := BedrockEmbedRequests(map[string]any{"input": many}, "cohere.embed-english-v3"); err == nil {
			t.Fatal("97 texts accepted")
		}
	})
	t.Run("base64", func(t *testing.T) {
		out, err := BedrockEmbedResponse("t", [][]byte{[]byte(`{"embedding":[0.5,-2,1e-3],"inputTextTokenCount":1}`)}, 0, true)
		if err != nil {
			t.Fatal(err)
		}
		enc := str(brDecode(t, string(out))["data"].([]any)[0].(map[string]any)["embedding"])
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(raw) != 12 {
			t.Fatalf("base64: %v %d", err, len(raw))
		}
		for i, want := range []float32{0.5, -2, 1e-3} {
			if got := math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i:])); got != want {
				t.Fatalf("value %d: %v", i, got)
			}
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, tc := range []struct{ body, model string }{
			{`{"input":"a"}`, "anthropic.claude-3"}, {`{"input":[[1,2,3]]}`, "amazon.titan-embed-text-v2:0"},
			{`{"input":[]}`, "amazon.titan-embed-text-v2:0"}, {`{"input":5}`, "cohere.embed-english-v3"}, {`{}`, "cohere.embed-english-v3"},
		} {
			var ce *core.Error
			if _, err := BedrockEmbedRequests(brDecode(t, tc.body), tc.model); !errors.As(err, &ce) || ce.Status != 400 {
				t.Errorf("%s on %s: want 400, got %v", tc.body, tc.model, err)
			}
		}
		var ce *core.Error
		if _, err := BedrockEmbedResponse("m", [][]byte{[]byte(`{"message":"Malformed input request"}`)}, 0, false); !errors.As(err, &ce) || !ce.Upstream {
			t.Fatalf("error doc: %v", err)
		}
		if _, err := BedrockEmbedResponse("m", [][]byte{[]byte(`{}`)}, 0, false); !errors.As(err, &ce) || ce.Status != 502 {
			t.Fatalf("empty doc: %v", err)
		}
		if _, err := BedrockEmbedResponse("m", [][]byte{[]byte(`nope`)}, 0, false); err == nil {
			t.Fatal("invalid JSON accepted")
		}
	})
}
