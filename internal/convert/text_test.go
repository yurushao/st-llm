package convert

import (
	"reflect"
	"strings"
	"testing"

	"stllm/internal/core"
)

const oaTextBody = `{"model":"m","messages":[
	{"role":"system","content":"SYS"},
	{"role":"user","content":[{"type":"text","text":"U1"},{"type":"image_url","image_url":{"url":"https://x/y.png"}},{"type":"text","text":"U2"}]},
	{"role":"assistant","content":"A1","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\"secret\":\"ARGS\"}"}}]},
	{"role":"tool","tool_call_id":"c1","content":"T1"},
	{"role":"user","content":""}],
	"tools":[{"type":"function","function":{"name":"f","description":"DESC","parameters":{"type":"object"}}}]}`

const anTextBody = `{"model":"m","system":[{"type":"text","text":"SYS1"},{"type":"text","text":"SYS2"}],"messages":[
	{"role":"user","content":"U1"},
	{"role":"assistant","content":[{"type":"thinking","thinking":"THINK","signature":"s"},{"type":"text","text":"A1"},{"type":"tool_use","id":"t1","name":"f","input":{"secret":"ARGS"}}]},
	{"role":"user","content":[
		{"type":"tool_result","tool_use_id":"t1","content":"T1"},
		{"type":"tool_result","tool_use_id":"t2","content":[{"type":"text","text":"T2"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]},
		{"type":"document","source":{"type":"text","media_type":"text/plain","data":"DOC"}},
		{"type":"text","text":"U2"}]}],
	"tools":[{"name":"f","description":"DESC","input_schema":{"type":"object"}}]}`

func TestMapInputTexts(t *testing.T) {
	type call struct{ role, text string }
	cases := []struct {
		format, body string
		want         []call
	}{
		{core.FormatOpenAI, oaTextBody, []call{{"system", "SYS"}, {"user", "U1"}, {"user", "U2"}, {"assistant", "A1"}, {"tool", "T1"}}},
		{core.FormatAzure, oaTextBody, []call{{"system", "SYS"}, {"user", "U1"}, {"user", "U2"}, {"assistant", "A1"}, {"tool", "T1"}}},
		{core.FormatAnthropic, anTextBody, []call{{"system", "SYS1"}, {"system", "SYS2"}, {"user", "U1"}, {"assistant", "A1"}, {"tool", "T1"}, {"tool", "T2"}, {"document", "DOC"}, {"user", "U2"}}},
		{core.FormatAnthropic, `{"system":"S","messages":[{"role":"user","content":"U"}]}`, []call{{"system", "S"}, {"user", "U"}}},
		{core.FormatOpenAI, `{"prompt":["P1","P2"]}`, []call{{"user", "P1"}, {"user", "P2"}}},
		{core.FormatOpenAI, `{"input":"E1"}`, []call{{"user", "E1"}}},
	}
	for _, tc := range cases {
		body := obj(t, tc.body)
		snapshot := deepCopy(body)
		var got []call
		out, n := MapInputTexts(body, tc.format, func(role, text string) string {
			got = append(got, call{role, text})
			return "[" + text + "]"
		})
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s visited %v, want %v", tc.format, got, tc.want)
		}
		if n != len(tc.want) {
			t.Errorf("changed = %d, want %d", n, len(tc.want))
		}
		if !reflect.DeepEqual(body, snapshot) {
			t.Fatalf("%s: input body was mutated", tc.format)
		}
		// Every visited text is rewritten in the result, nothing else is touched.
		s := string(toJSON(out))
		for _, c := range tc.want {
			if !strings.Contains(s, `"[`+c.text+`]"`) {
				t.Errorf("%s: %q not rewritten in %s", tc.format, c.text, s)
			}
		}
		for _, untouched := range []string{"[DESC]", "[ARGS]", "[THINK]", "[AAAA]", "[https"} {
			if strings.Contains(s, untouched) {
				t.Errorf("%s: %s must not be rewritten", tc.format, untouched)
			}
		}
		// The rewritten body is still convertible and mapping it back restores the original.
		back, n2 := MapInputTexts(out, tc.format, func(_, text string) string { return strings.Trim(text, "[]") })
		if n2 != n || !reflect.DeepEqual(back, snapshot) {
			t.Errorf("%s: mapping back did not restore the body", tc.format)
		}
	}
}

func TestMapInputTextsNoChange(t *testing.T) {
	body := obj(t, oaTextBody)
	out, n := MapInputTexts(body, core.FormatOpenAI, func(_, text string) string { return text })
	if n != 0 || reflect.ValueOf(out).Pointer() != reflect.ValueOf(body).Pointer() {
		t.Errorf("unchanged body must be returned as-is (n=%d)", n)
	}
	if out, n := MapInputTexts(nil, core.FormatOpenAI, func(_, s string) string { return strings.ToUpper(s) }); out != nil || n != 0 {
		t.Errorf("nil body: %v %d", out, n)
	}
}

func TestInputText(t *testing.T) {
	if got := InputText(obj(t, oaTextBody), core.FormatOpenAI); got != "SYS\nU1\nU2\nA1\nT1" {
		t.Errorf("openai: %q", got)
	}
	if got := InputText(obj(t, anTextBody), core.FormatAnthropic); got != "SYS1\nSYS2\nU1\nA1\nT1\nT2\nDOC\nU2" {
		t.Errorf("anthropic: %q", got)
	}
	if got := InputText(map[string]any{}, core.FormatOpenAI); got != "" {
		t.Errorf("empty: %q", got)
	}
}

func TestResponseTexts(t *testing.T) {
	oa := `{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"手机 13800138000","reasoning_content":"R","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"p\":\"13800138000\"}"}}]},"finish_reason":"stop"},
		{"index":1,"message":{"role":"assistant","content":[{"type":"text","text":"second"}]}}],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`
	an := `{"id":"msg_1","content":[{"type":"thinking","thinking":"R","signature":"s"},{"type":"text","text":"手机 13800138000"},{"type":"tool_use","id":"t","name":"f","input":{"p":"13800138000"}},{"type":"text","text":"second"}],"usage":{"input_tokens":1,"output_tokens":2}}`
	mask := func(s string) string { return strings.ReplaceAll(s, "13800138000", "***") }

	for format, body := range map[string]string{core.FormatOpenAI: oa, core.FormatAnthropic: an} {
		if got := ResponseText(format, []byte(body)); got != "手机 13800138000second" {
			t.Errorf("%s ResponseText = %q", format, got)
		}
		out, n, err := MapResponseTexts(format, []byte(body), mask)
		if err != nil || n != 1 {
			t.Fatalf("%s: n=%d err=%v", format, n, err)
		}
		if got := ResponseText(format, out); got != "手机 ***second" {
			t.Errorf("%s masked text = %q", format, got)
		}
		// Only visible text is rewritten: tool arguments, reasoning and usage are preserved exactly.
		want := obj(t, body)
		walkResponseTexts(want, format, mask)
		jsonEq(t, string(toJSON(want)), out)
		if strings.Count(string(out), "13800138000") != 1 {
			t.Errorf("%s: tool arguments must be untouched: %s", format, out)
		}
		// Unchanged: the very same bytes come back.
		same, n, err := MapResponseTexts(format, []byte(body), func(s string) string { return s })
		if err != nil || n != 0 || string(same) != body {
			t.Errorf("%s: unchanged response must be returned verbatim", format)
		}
	}
	if got := ResponseText(core.FormatOpenAI, []byte(`{"choices":[{"text":"legacy"}]}`)); got != "legacy" {
		t.Errorf("legacy completion text = %q", got)
	}
	if got := ResponseText(core.FormatOpenAI, []byte(`garbage`)); got != "" {
		t.Errorf("garbage: %q", got)
	}
	if _, _, err := MapResponseTexts(core.FormatOpenAI, []byte(`garbage`), mask); err == nil {
		t.Error("want error for invalid body")
	}
}

func TestEstimateTokens(t *testing.T) {
	cases := []struct {
		text string
		want int64
	}{
		{"", 0},
		{"a", 1},
		{"abcd", 1},
		{"abcde", 2},
		{strings.Repeat("word ", 100), 125}, // 500 bytes / 4
		{"你好世界", 4},
		{strings.Repeat("中", 1000), 1000},
		{"你好, world!", 2 + 2}, // 2 CJK + 8 ASCII bytes
		{"こんにちは", 5},
		{"안녕하세요", 5},
		{"，。！", 3},      // full-width punctuation
		{"привет", 3},   // 12 bytes of Cyrillic / 4
		{"\xff\xfe", 1}, // invalid UTF-8 must not panic
	}
	for _, tc := range cases {
		if got := EstimateTokens(tc.text); got != tc.want {
			t.Errorf("EstimateTokens(%q) = %d, want %d", tc.text, got, tc.want)
		}
	}
	// Sanity: the same number of characters costs far more in Chinese than in English, and Chinese text of
	// the same byte length is not undercounted the way a bytes/4 heuristic would.
	zh, en := strings.Repeat("人工智能", 250), strings.Repeat("abcd", 250)
	if EstimateTokens(zh) != 1000 || EstimateTokens(en) != 250 {
		t.Errorf("zh=%d en=%d", EstimateTokens(zh), EstimateTokens(en))
	}
	if EstimateTokens(zh) <= int64(len(zh))/4 {
		t.Errorf("Chinese must be estimated above bytes/4")
	}
}

func TestEstimateRequestTokens(t *testing.T) {
	text := strings.Repeat("中", 400)
	plain := obj(t, `{"messages":[{"role":"user","content":"`+text+`"}]}`)
	if got := EstimateRequestTokens(plain, core.FormatOpenAI); got != 400+tokensPerMessage+tokensPerRequest {
		t.Errorf("plain = %d", got)
	}
	if got := EstimateRequestTokens(plain, core.FormatAnthropic); got != 400+tokensPerMessage+tokensPerRequest {
		t.Errorf("plain anthropic = %d", got)
	}

	// Images add a flat cost and base64 payloads are never counted as text.
	big := strings.Repeat("A", 400000)
	withImg := obj(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"`+text+`"},{"type":"image_url","image_url":{"url":"data:image/png;base64,`+big+`"}}]}]}`)
	if got := EstimateRequestTokens(withImg, core.FormatOpenAI); got != 400+tokensPerImage+tokensPerMessage+tokensPerRequest {
		t.Errorf("with image = %d", got)
	}
	anImg := obj(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"`+text+`"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"`+big+`"}}]}]}`)
	if got := EstimateRequestTokens(anImg, core.FormatAnthropic); got != 400+tokensPerImage+tokensPerMessage+tokensPerRequest {
		t.Errorf("anthropic with image = %d", got)
	}

	// Tools and tool calls increase the estimate; both formats of the same conversation land close together.
	oa := obj(t, oaTextBody)
	base := EstimateRequestTokens(obj(t, `{"messages":[{"role":"user","content":"hi"}]}`), core.FormatOpenAI)
	full := EstimateRequestTokens(oa, core.FormatOpenAI)
	if full <= base+20 {
		t.Errorf("full=%d base=%d", full, base)
	}
	delete(oa, "tools")
	if noTools := EstimateRequestTokens(oa, core.FormatOpenAI); noTools >= full {
		t.Errorf("tool schemas must count: %d vs %d", noTools, full)
	}
	src := obj(t, oaTextBody)
	an, err := OpenAIToAnthropicRequest(src, 100)
	if err != nil {
		t.Fatal(err)
	}
	a, o := EstimateRequestTokens(an, core.FormatAnthropic), EstimateRequestTokens(src, core.FormatOpenAI)
	if d := a - o; d < -20 || d > 20 {
		t.Errorf("estimates diverge across formats: anthropic=%d openai=%d", a, o)
	}
	if EstimateRequestTokens(nil, core.FormatOpenAI) != 0 {
		t.Error("nil body")
	}
	snapshot := deepCopy(src)
	EstimateRequestTokens(src, core.FormatOpenAI)
	InputText(src, core.FormatOpenAI)
	if !reflect.DeepEqual(src, snapshot) {
		t.Error("estimation must not mutate the body")
	}
}
