package cache

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func decodeBody(t testing.TB, s string, useNumber bool) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	if useNumber {
		dec.UseNumber()
	}
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("bad test json %s: %v", s, err)
	}
	return m
}

func key(t testing.TB, s string) string {
	return RequestKey("key:abc", "/v1/chat/completions", "gpt-4o", decodeBody(t, s, false))
}

func TestRequestKeyShape(t *testing.T) {
	k := key(t, `{"model":"gpt-4o"}`)
	if len(k) != 64 || strings.Trim(k, "0123456789abcdef") != "" {
		t.Fatalf("not a hex sha-256: %q", k)
	}
	if k != key(t, `{"model":"gpt-4o"}`) {
		t.Fatal("not deterministic")
	}
	if RequestKey("", "", "", nil) != RequestKey("", "", "", map[string]any{}) {
		t.Fatal("nil and empty body must agree")
	}
}

func TestRequestKeyOrderInsensitive(t *testing.T) {
	a := key(t, `{"model":"m","messages":[{"role":"user","content":"hi","name":"bob"}],"temperature":0,"response_format":{"type":"json_schema","json_schema":{"name":"x","strict":true,"schema":{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}}}}`)
	b := key(t, `{"response_format":{"json_schema":{"schema":{"properties":{"b":{"type":"number"},"a":{"type":"string"}},"type":"object"},"strict":true,"name":"x"},"type":"json_schema"},"temperature":0,"messages":[{"name":"bob","content":"hi","role":"user"}],"model":"m"}`)
	if a != b {
		t.Fatal("object key order (top level or nested) must not matter")
	}
	// A body with more keys than the on-stack sort buffer.
	var x, y []string
	for i := 0; i < 60; i++ {
		kv := `"k` + strconv.Itoa(i) + `":` + strconv.Itoa(i%10)
		x = append(x, kv)
		y = append([]string{kv}, y...)
	}
	if key(t, "{"+strings.Join(x, ",")+"}") != key(t, "{"+strings.Join(y, ",")+"}") {
		t.Fatal("large objects must be order-insensitive too")
	}
}

func TestRequestKeyNumberForms(t *testing.T) {
	forms := []string{`1`, `1.0`, `1e0`, `10e-1`, `1.000`, `0.1E1`}
	want := key(t, `{"temperature":1,"n":[1,{"x":1}]}`)
	for _, f := range forms {
		s := `{"temperature":` + f + `,"n":[` + f + `,{"x":` + f + `}]}`
		for _, useNumber := range []bool{false, true} {
			got := RequestKey("key:abc", "/v1/chat/completions", "gpt-4o", decodeBody(t, s, useNumber))
			if got != want {
				t.Errorf("number form %s (UseNumber=%v) hashes differently", f, useNumber)
			}
		}
	}
	// Native Go numeric types, as produced by code that builds bodies programmatically.
	base := RequestKey("s", "e", "m", map[string]any{"max_tokens": float64(256), "top_p": 0.5, "seed": float64(-7), "z": float64(0)})
	for _, body := range []map[string]any{
		{"max_tokens": 256, "top_p": 0.5, "seed": -7, "z": 0},
		{"max_tokens": int64(256), "top_p": float32(0.5), "seed": int32(-7), "z": uint8(0)},
		{"max_tokens": uint64(256), "top_p": json.Number("0.50"), "seed": json.Number("-7.0"), "z": json.Number("-0")},
		{"max_tokens": json.Number("2.56e2"), "top_p": json.Number("5e-1"), "seed": int8(-7), "z": float64(0) * -1},
	} {
		if RequestKey("s", "e", "m", body) != base {
			t.Errorf("numeric forms differ: %#v", body)
		}
	}
	// Different numbers stay different, including beyond float64's integer precision.
	distinct := []string{`0`, `1`, `-1`, `0.1`, `0.10000001`, `1e21`, `1e22`, `9007199254740993`, `9007199254740992`, `1.5`}
	seen := map[string]string{}
	for _, d := range distinct {
		k := RequestKey("s", "e", "m", decodeBody(t, `{"v":`+d+`}`, true))
		if prev, dup := seen[k]; dup {
			t.Errorf("%s and %s collide", prev, d)
		}
		seen[k] = d
	}
	// Types are not confused.
	types := []string{`{"v":1}`, `{"v":"1"}`, `{"v":true}`, `{"v":null}`, `{}`, `{"v":[1]}`, `{"v":{"1":1}}`, `{"v":[]}`, `{"v":{}}`, `{"v":""}`, `{"v":false}`, `{"v":0}`}
	seen = map[string]string{}
	for _, s := range types {
		k := key(t, s)
		if prev, dup := seen[k]; dup {
			t.Errorf("%s and %s collide", prev, s)
		}
		seen[k] = s
	}
}

func TestRequestKeyVolatileFields(t *testing.T) {
	base := key(t, `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	with := key(t, `{"model":"m","messages":[{"role":"user","content":"hi"}],
		"stream":true,"stream_options":{"include_usage":true},"user":"u-123","metadata":{"trace":"abc"},
		"cache":{"ttl":60},"fallbacks":["m2"],"tags":["a"],"request_id":"req-1"}`)
	if base != with {
		t.Fatal("volatile top-level fields must be ignored")
	}
	// ... but only at the top level,
	if base == key(t, `{"model":"m","messages":[{"role":"user","content":"hi","user":"x"}]}`) {
		t.Fatal("nested fields named like volatile ones must count")
	}
	if key(t, `{"tool":{"metadata":{"a":1}}}`) == key(t, `{"tool":{"metadata":{"a":2}}}`) {
		t.Fatal("nested metadata must count")
	}
	// and everything else matters.
	for _, other := range []string{
		`{"model":"m","messages":[{"role":"user","content":"hi!"}]}`,
		`{"model":"m","messages":[{"role":"system","content":"hi"}]}`,
		`{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":5}`,
		`{"model":"m2","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[]}`,
	} {
		if key(t, other) == base {
			t.Errorf("%s must not share the key", other)
		}
	}
}

func TestRequestKeySeparation(t *testing.T) {
	body := decodeBody(t, `{"messages":[{"role":"user","content":"hi"}]}`, false)
	seen := map[string]string{}
	for _, c := range [][3]string{
		{"", "/v1/chat/completions", "gpt-4o"},
		{"team:1", "/v1/chat/completions", "gpt-4o"},
		{"team:2", "/v1/chat/completions", "gpt-4o"},
		{"key:1", "/v1/chat/completions", "gpt-4o"},
		{"team:1", "/v1/completions", "gpt-4o"},
		{"team:1", "/v1/chat/completions", "gpt-4o-mini"},
		// Field boundaries are unambiguous: shifting characters between fields changes the key.
		{"team:1/v1", "/chat/completions", "gpt-4o"},
		{"team:1", "/v1/chat/completionsgpt", "-4o"},
		{"", "team:1/v1/chat/completions", "gpt-4o"},
	} {
		k := RequestKey(c[0], c[1], c[2], body)
		if prev, dup := seen[k]; dup {
			t.Errorf("%v collides with %s", c, prev)
		}
		seen[k] = strings.Join(c[:], "|")
	}
}

func TestRequestKeyArraysAndNesting(t *testing.T) {
	if key(t, `{"stop":["a","b"]}`) == key(t, `{"stop":["b","a"]}`) {
		t.Fatal("array order must matter")
	}
	if key(t, `{"a":[["x"],["y"]]}`) == key(t, `{"a":[["x","y"]]}`) {
		t.Fatal("array nesting must matter")
	}
	if key(t, `{"a":["xy"]}`) == key(t, `{"a":["x","y"]}`) {
		t.Fatal("string boundaries must matter")
	}
	if key(t, `{"a":{"b":{"c":1}}}`) == key(t, `{"a":{"b":1,"c":1}}`) {
		t.Fatal("object nesting must matter")
	}
	if key(t, `{"a":"s3:abc"}`) == key(t, `{"a":"abc"}`) {
		t.Fatal("strings that look like the encoding must not confuse it")
	}
	// Typed Go values canonicalise like their JSON form.
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	typed := RequestKey("s", "e", "m", map[string]any{
		"messages": []msg{{"user", "hi"}},
		"stop":     []string{"a", "b"},
		"opts":     map[string]int{"y": 2, "x": 1},
		"parts":    []map[string]any{{"b": 1.0, "a": "t"}},
	})
	generic := RequestKey("s", "e", "m", decodeBody(t,
		`{"messages":[{"content":"hi","role":"user"}],"stop":["a","b"],"opts":{"x":1,"y":2},"parts":[{"a":"t","b":1}]}`, false))
	if typed != generic {
		t.Fatal("typed values must hash like their JSON form")
	}
	// Unmarshalable values do not panic and stay deterministic.
	odd := map[string]any{"c": make(chan int)}
	if RequestKey("s", "e", "m", odd) != RequestKey("s", "e", "m", map[string]any{"c": make(chan int)}) {
		t.Fatal("unmarshalable values must hash deterministically")
	}
}

func TestRequestKeyDoesNotMutateBody(t *testing.T) {
	body := decodeBody(t, `{"model":"m","stream":true,"user":"u","metadata":{"a":1}}`, false)
	RequestKey("s", "e", "m", body)
	if len(body) != 4 || body["stream"] != true {
		t.Fatalf("body was modified: %v", body)
	}
}

func TestCacheable(t *testing.T) {
	cases := []struct {
		body          string
		deterministic bool
		ok, noStore   bool
		ttl           time.Duration
	}{
		{`{}`, false, true, false, 0},
		{`{"temperature":0.7}`, false, true, false, 0},
		{`{"temperature":0.7}`, true, false, true, 0},
		{`{"temperature":0}`, true, true, false, 0},
		{`{"temperature":0.0}`, true, true, false, 0},
		{`{"temperature":null}`, true, true, false, 0},
		{`{"top_p":0.9}`, true, true, false, 0}, // temperature not explicitly set
		{`{"n":1}`, false, true, false, 0},
		{`{"n":2}`, false, false, true, 0},
		{`{"n":3,"cache":{"ttl":10}}`, false, false, true, 10 * time.Second},
		{`{"cache":{"no-cache":true}}`, false, false, false, 0},
		{`{"cache":{"no-cache":false}}`, false, true, false, 0},
		{`{"cache":{"no-store":true}}`, false, false, true, 0},
		{`{"cache":{"no-cache":true,"no-store":true}}`, false, false, true, 0},
		{`{"cache":{"ttl":120}}`, false, true, false, 2 * time.Minute},
		{`{"cache":{"ttl":1.5}}`, false, true, false, 1500 * time.Millisecond},
		{`{"cache":{"ttl":0}}`, false, true, false, 0},
		{`{"cache":{"ttl":-5}}`, false, true, false, 0},
		{`{"cache":{"ttl":"60"}}`, false, true, false, 0},
		{`{"cache":{"ttl":1e30}}`, false, true, false, maxRequestTTL},
		{`{"cache":{"ttl":60,"no-cache":true}}`, false, false, false, time.Minute},
		{`{"cache":true}`, false, true, false, 0},
		{`{"cache":{"no-cache":"true"}}`, false, true, false, 0},
	}
	for _, c := range cases {
		for _, useNumber := range []bool{false, true} {
			ok, noStore, ttl := Cacheable(decodeBody(t, c.body, useNumber), c.deterministic)
			if ok != c.ok || noStore != c.noStore || ttl != c.ttl {
				t.Errorf("Cacheable(%s, %v) [UseNumber=%v] = (%v, %v, %v), want (%v, %v, %v)",
					c.body, c.deterministic, useNumber, ok, noStore, ttl, c.ok, c.noStore, c.ttl)
			}
		}
	}
	if ok, noStore, ttl := Cacheable(nil, true); !ok || noStore || ttl != 0 {
		t.Fatal("nil body must be cacheable")
	}
	if ok, _, _ := Cacheable(map[string]any{"n": 2}, false); ok {
		t.Fatal("native int n > 1 must not be cacheable")
	}
	if ok, _, _ := Cacheable(map[string]any{"temperature": 1}, true); ok {
		t.Fatal("native int temperature > 0 must not be cacheable")
	}
}

// benchBody builds a chat request whose JSON form is about 4 KiB.
func benchBody(tb testing.TB) map[string]any {
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-4o","temperature":0,"max_tokens":1024,"top_p":1,"stream":true,"user":"u-1",
	"metadata":{"trace_id":"abc"},"tools":[{"type":"function","function":{"name":"get_weather","description":"Get the weather for a city",
	"parameters":{"type":"object","properties":{"city":{"type":"string"},"unit":{"type":"string","enum":["c","f"]}},"required":["city"]}}}],
	"messages":[{"role":"system","content":"You are a helpful assistant for an enterprise knowledge base."}`)
	para := strings.Repeat("请根据以下合同条款总结双方的权利与义务，并列出潜在风险点。", 4)
	for i := 0; i < 10; i++ {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		sb.WriteString(`,{"role":"` + role + `","content":"` + para + `"}`)
	}
	sb.WriteString(`]}`)
	s := sb.String()
	if len(s) < 3800 || len(s) > 4400 {
		tb.Fatalf("bench body is %d bytes, want about 4 KiB", len(s))
	}
	return decodeBody(tb, s, false)
}

func BenchmarkRequestKey(b *testing.B) {
	body := benchBody(b)
	raw, _ := json.Marshal(body)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		RequestKey("key:0123456789abcdef", "/v1/chat/completions", "gpt-4o", body)
	}
}
