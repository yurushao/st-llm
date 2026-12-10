package guardrail

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
)

// ---------- signature vectors from the official documentation ----------

// Alibaba Cloud "V3版本请求体&签名机制": the fixed RunInstances example.
func TestAliyunV3DocVector(t *testing.T) {
	auth := aliyunAuthV3("POST", "/",
		map[string]string{"ImageId": "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd", "RegionId": "cn-shanghai"},
		map[string]string{
			"host":                  "ecs.cn-shanghai.aliyuncs.com",
			"x-acs-action":          "RunInstances",
			"x-acs-content-sha256":  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"x-acs-date":            "2023-10-26T10:22:32Z",
			"x-acs-signature-nonce": "3156853299f313e23d1673dc12e1703d",
			"x-acs-version":         "2014-05-26",
			"user-agent":            "must-not-be-signed",
		}, "YourAccessKeyId", "YourAccessKeySecret")
	want := "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
	if auth != want {
		t.Fatalf("got  %s\nwant %s", auth, want)
	}
}

// Tencent Cloud "签名方法 v3": the worked DescribeInstances example. The page prints its credentials
// masked; the intermediate values it publishes (SecretDate ...) are reproduced exactly by the literal
// masked strings, which is what the example was computed with.
func TestTC3DocVector(t *testing.T) {
	// The example payload spells the value with JSON unicode escapes (a literal backslash followed by u672a ...).
	esc := func(cp string) string { return string(rune(92)) + "u" + cp }
	payload := `{"Limit": 1, "Filters": [{"Values": ["` + esc("672a") + esc("547d") + esc("540d") + `"], "Name": "instance-name"}]}`
	if got := sha256Hex([]byte(payload)); got != "35e9c5b0e3ae67532d3c9f17ead6c90222632e5b1ff7f6e89887f1398934f064" {
		t.Fatalf("payload hash %s", got)
	}
	secretID, secretKey := "AKID"+strings.Repeat("*", 32), strings.Repeat("*", 32)
	if got := hex.EncodeToString(hmacSHA256([]byte("TC3"+secretKey), "2019-02-25")); got != "da98fb70dcf6b112dc21038d1eeeb3a95c74b4dcb12c1131f864f6066bd02be0" {
		t.Fatalf("SecretDate %s", got)
	}
	auth := tc3Authorization(secretID, secretKey, "cvm", "cvm.tencentcloudapi.com", "DescribeInstances",
		"application/json; charset=utf-8", []byte(payload), 1551113065)
	want := "TC3-HMAC-SHA256 Credential=" + secretID + "/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=10b1a37a7301a02ca19a647ad722d5e43b4b3cff309d421d85b46093f6ab6c4f"
	if auth != want {
		t.Fatalf("got  %s\nwant %s", auth, want)
	}
}

// ---------- fakes (each verifies the signature with code independent of the implementation) ----------

type fakeLog struct {
	mu    sync.Mutex
	texts []string
	calls atomic.Int64
}

func (f *fakeLog) add(s string) {
	f.calls.Add(1)
	f.mu.Lock()
	f.texts = append(f.texts, s)
	f.mu.Unlock()
}

func (f *fakeLog) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.texts...)
}

// rfc3986 is an independent percent-encoder built on net/url (the documented "replace + * %7E" recipe).
func rfc3986(s string) string {
	e := url.QueryEscape(s)
	e = strings.ReplaceAll(e, "+", "%20")
	e = strings.ReplaceAll(e, "*", "%2A")
	return strings.ReplaceAll(e, "%7E", "~")
}

const (
	testAKID   = "LTAI-test-key-id"
	testSecret = "s3cr3t-access-key-VALUE"
)

// aliyunFake answers RiskLevel "high" with label contraband_drug for texts containing "drug", "medium"
// for "meh", else none.
func aliyunFake(t *testing.T, log *fakeLog, services *[]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, err := url.ParseQuery(string(body))
		if err != nil || r.Method != "POST" {
			http.Error(w, "bad", 400)
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "" { // V3
			var names []string
			for k := range r.Header {
				lk := strings.ToLower(k)
				if lk == "content-type" || strings.HasPrefix(lk, "x-acs-") {
					names = append(names, lk)
				}
			}
			names = append(names, "host")
			sort.Strings(names)
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != r.Header.Get("x-acs-content-sha256") {
				http.Error(w, "content hash", 400)
				return
			}
			canon := "POST\n/\n\n"
			for _, n := range names {
				v := r.Header.Get(n)
				if n == "host" {
					v = r.Host
				}
				canon += n + ":" + v + "\n"
			}
			canon += "\n" + strings.Join(names, ";") + "\n" + r.Header.Get("x-acs-content-sha256")
			cs := sha256.Sum256([]byte(canon))
			m := hmac.New(sha256.New, []byte(testSecret))
			m.Write([]byte("ACS3-HMAC-SHA256\n" + hex.EncodeToString(cs[:])))
			want := "ACS3-HMAC-SHA256 Credential=" + testAKID + ",SignedHeaders=" + strings.Join(names, ";") + ",Signature=" + hex.EncodeToString(m.Sum(nil))
			if auth != want || r.Header.Get("x-acs-action") != "TextModerationPlus" || r.Header.Get("x-acs-version") != "2022-03-02" {
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"Code":408,"Message":"SignatureDoesNotMatch"}`))
				return
			}
		} else { // V1
			var keys []string
			for k := range form {
				if k != "Signature" {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, rfc3986(k)+"="+rfc3986(form.Get(k)))
			}
			sts := "POST&%2F&" + rfc3986(strings.Join(parts, "&"))
			m := hmac.New(sha1.New, []byte(testSecret+"&"))
			m.Write([]byte(sts))
			ok := base64.StdEncoding.EncodeToString(m.Sum(nil)) == form.Get("Signature") &&
				form.Get("AccessKeyId") == testAKID && form.Get("Action") == "TextModerationPlus" &&
				form.Get("Version") == "2022-03-02" && form.Get("SignatureMethod") == "HMAC-SHA1" &&
				form.Get("SignatureVersion") == "1.0" && form.Get("SignatureNonce") != "" && form.Get("Format") == "JSON"
			if _, perr := time.Parse("2006-01-02T15:04:05Z", form.Get("Timestamp")); perr != nil {
				ok = false
			}
			if !ok {
				_, _ = w.Write([]byte(`{"Code":408,"Message":"SignatureDoesNotMatch"}`))
				return
			}
		}
		var sp struct {
			Content string `json:"content"`
		}
		if json.Unmarshal([]byte(form.Get("ServiceParameters")), &sp) != nil {
			http.Error(w, "bad", 400)
			return
		}
		log.add(sp.Content)
		if services != nil {
			mu.Lock()
			*services = append(*services, form.Get("Service"))
			mu.Unlock()
		}
		switch {
		case strings.Contains(sp.Content, "drug"):
			_, _ = w.Write([]byte(`{"Code":200,"Message":"OK","RequestId":"r","Data":{"RiskLevel":"high","Result":[{"Label":"contraband_drug","Confidence":99.1,"RiskWords":"drug"}],"Advice":[{"Answer":"no"}]}}`))
		case strings.Contains(sp.Content, "meh"):
			_, _ = w.Write([]byte(`{"Code":200,"Message":"OK","Data":{"RiskLevel":"medium","Result":[{"Label":"inappropriate_oral"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"Code":200,"Message":"OK","Data":{"RiskLevel":"none","Result":[{"Label":"nonLabel"}]}}`))
		}
	}))
}

func aliyunCfg(url, action, sigv string) config.Guardrail {
	return config.Guardrail{Name: "ali", Type: "aliyun_text_moderation", Stage: "both", Action: action,
		Aliyun: config.GuardrailAliyun{AccessKeyID: testAKID, AccessKeySecret: testSecret, Endpoint: url, SignatureVersion: sigv}}
}

func TestAliyunModeration(t *testing.T) {
	for _, sigv := range []string{"v1", "v3"} {
		t.Run(sigv, func(t *testing.T) {
			var log fakeLog
			var services []string
			srv := aliyunFake(t, &log, &services)
			defer srv.Close()
			set := mustEngine(t, aliyunCfg(srv.URL, "block", sigv)).Select(nil)

			if _, v := set.CheckInput(bg, "hello 你好 a+b*c~d e/f?&="); v.Blocked || len(v.Hits) != 0 {
				t.Fatalf("clean text: %+v", v)
			}
			_, v := set.CheckInput(bg, "buy drug now")
			if !v.Blocked || v.Guardrail != "ali" || v.Category != "contraband_drug" {
				t.Fatalf("want block contraband_drug, got %+v", v)
			}
			for _, h := range v.Hits {
				if h.Match != "" {
					t.Fatalf("hit carries matched text: %+v", h)
				}
			}
			// medium risk is below the default block_level (high)
			if _, v := set.CheckInput(bg, "meh"); v.Blocked {
				t.Fatalf("medium must not block at block_level high: %+v", v)
			}
			if _, v := set.CheckOutput(bg, "drug"); !v.Blocked {
				t.Fatal("output stage must block")
			}
			if got := strings.Join(services, ","); got != "llm_query_moderation,llm_query_moderation,llm_query_moderation,llm_response_moderation" {
				t.Fatalf("services per stage: %s", got)
			}
		})
	}
}

func TestAliyunBlockLevelAndBadSignature(t *testing.T) {
	var log fakeLog
	srv := aliyunFake(t, &log, nil)
	defer srv.Close()
	c := aliyunCfg(srv.URL, "block", "")
	c.Aliyun.BlockLevel = "medium"
	if _, v := mustEngine(t, c).Select(nil).CheckInput(bg, "meh"); !v.Blocked || v.Category != "inappropriate_oral" {
		t.Fatalf("block_level medium: %+v", v)
	}
	// A wrong secret is an API error (Code != 200) -> fail closed, with no secret in the verdict.
	c = aliyunCfg(srv.URL, "block", "")
	c.Aliyun.AccessKeySecret = "wrong-secret-value"
	_, v := mustEngine(t, c).Select(nil).CheckInput(bg, "hello")
	if !v.Blocked || v.Category != "aliyun_error" {
		t.Fatalf("bad signature must fail closed: %+v", v)
	}
	if strings.Contains(v.Message, "wrong-secret") || strings.Contains(v.Message, srv.URL) {
		t.Fatalf("message leaks: %s", v.Message)
	}
	if log.calls.Load() != 1 {
		t.Fatalf("fake accepted a badly signed request (calls=%d)", log.calls.Load())
	}
}

func TestAliyunChunking(t *testing.T) {
	var log fakeLog
	srv := aliyunFake(t, &log, nil)
	defer srv.Close()
	set := mustEngine(t, aliyunCfg(srv.URL, "block", "")).Select(nil)
	// 4500 characters (multi-byte) -> 3 calls of at most 2000 characters; the violation sits in the last one.
	text := strings.Repeat("好", 4400) + " drug " + strings.Repeat("好", 94)
	_, v := set.CheckInput(bg, text)
	if !v.Blocked {
		t.Fatalf("violation in a later chunk must block: %+v", v)
	}
	got := log.all()
	if len(got) != 3 {
		t.Fatalf("want 3 chunks, got %d", len(got))
	}
	total := 0
	for _, g := range got {
		if n := len([]rune(g)); n > 2000 {
			t.Fatalf("chunk of %d characters", n)
		} else {
			total += n
		}
	}
	if total != 4500 {
		t.Fatalf("chunks cover %d characters, want 4500", total)
	}
	// Beyond 8 chunks the rest is not examined and that is reported.
	_, v = set.CheckInput(bg, strings.Repeat("a", 2000*remoteMaxChunks+1))
	if v.Blocked || len(v.Hits) != 1 || v.Hits[0].Category != "aliyun_truncated" {
		t.Fatalf("want aliyun_truncated hit, got %+v", v)
	}
}

func tencentFake(t *testing.T, log *fakeLog) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-TC-Timestamp")
		var sec int64
		for _, c := range ts {
			sec = sec*10 + int64(c-'0')
		}
		date := time.Unix(sec, 0).UTC().Format("2006-01-02")
		ps := sha256.Sum256(body)
		canon := "POST\n/\n\ncontent-type:" + r.Header.Get("Content-Type") + "\nhost:" + r.Host +
			"\nx-tc-action:" + strings.ToLower(r.Header.Get("X-TC-Action")) + "\n\ncontent-type;host;x-tc-action\n" + hex.EncodeToString(ps[:])
		cs := sha256.Sum256([]byte(canon))
		sts := "TC3-HMAC-SHA256\n" + ts + "\n" + date + "/tms/tc3_request\n" + hex.EncodeToString(cs[:])
		mac := func(k []byte, s string) []byte { m := hmac.New(sha256.New, k); m.Write([]byte(s)); return m.Sum(nil) }
		k := mac(mac(mac([]byte("TC3"+testSecret), date), "tms"), "tc3_request")
		want := "TC3-HMAC-SHA256 Credential=" + testAKID + "/" + date + "/tms/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=" + hex.EncodeToString(mac(k, sts))
		if r.Header.Get("Authorization") != want || r.Header.Get("X-TC-Action") != "TextModeration" ||
			r.Header.Get("X-TC-Version") != "2020-12-29" || r.Header.Get("X-TC-Region") == "" ||
			time.Since(time.Unix(sec, 0)).Abs() > 5*time.Minute {
			_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"x"},"RequestId":"r"}}`))
			return
		}
		var in struct{ Content, BizType string }
		_ = json.Unmarshal(body, &in)
		raw, err := base64.StdEncoding.DecodeString(in.Content)
		if err != nil {
			_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"InvalidParameterValue.ErrTextContentType","Message":"x"}}}`))
			return
		}
		log.add(string(raw))
		switch {
		case strings.Contains(string(raw), "drug"):
			_, _ = w.Write([]byte(`{"Response":{"Suggestion":"Block","Label":"Illegal","SubLabel":"Drug","Score":87,"Keywords":["drug"],"RequestId":"r"}}`))
		case strings.Contains(string(raw), "meh"):
			_, _ = w.Write([]byte(`{"Response":{"Suggestion":"Review","Label":"Abuse","SubLabel":"","Score":60,"RequestId":"r"}}`))
		default:
			_, _ = w.Write([]byte(`{"Response":{"Suggestion":"Pass","Label":"Normal","Score":0,"RequestId":"r"}}`))
		}
	}))
}

func tencentCfg(url, action string) config.Guardrail {
	return config.Guardrail{Name: "tx", Type: "tencent_text_moderation", Stage: "both", Action: action,
		Tencent: config.GuardrailTencent{SecretID: testAKID, SecretKey: testSecret, Endpoint: url}}
}

func TestTencentModeration(t *testing.T) {
	var log fakeLog
	srv := tencentFake(t, &log)
	defer srv.Close()
	set := mustEngine(t, tencentCfg(srv.URL, "block")).Select(nil)
	if _, v := set.CheckInput(bg, "你好, world"); v.Blocked || len(v.Hits) != 0 {
		t.Fatalf("clean: %+v", v)
	}
	if got := log.all(); len(got) != 1 || got[0] != "你好, world" {
		t.Fatalf("content not base64 round-tripped: %q", got)
	}
	if _, v := set.CheckInput(bg, "drug"); !v.Blocked || v.Category != "Illegal/Drug" {
		t.Fatalf("want block Illegal/Drug: %+v", v)
	}
	if _, v := set.CheckInput(bg, "meh"); v.Blocked {
		t.Fatalf("Review must not block by default: %+v", v)
	}
	c := tencentCfg(srv.URL, "block")
	c.Tencent.BlockOnReview = true
	if _, v := mustEngine(t, c).Select(nil).CheckInput(bg, "meh"); !v.Blocked || v.Category != "Abuse" {
		t.Fatalf("block_on_review: %+v", v)
	}
	c = tencentCfg(srv.URL, "block")
	c.Tencent.SecretKey = "other"
	if _, v := mustEngine(t, c).Select(nil).CheckInput(bg, "hi"); !v.Blocked || v.Category != "tencent_error" {
		t.Fatalf("bad signature must fail closed: %+v", v)
	}
}

type presidioFake struct {
	analyzer, anonymizer *httptest.Server
	analyzed, anonymized fakeLog
	lastAnalyze          atomic.Value // map[string]any
}

// newPresidioFake detects "a@b.co" (EMAIL_ADDRESS, 1.0) and "555-0100" (PHONE_NUMBER, 0.4).
func newPresidioFake(t *testing.T) *presidioFake {
	t.Helper()
	f := &presidioFake{}
	f.analyzer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		if r.URL.Path != "/analyze" || json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return
		}
		f.lastAnalyze.Store(in)
		text, _ := in["text"].(string)
		f.analyzed.add(text)
		var out []map[string]any
		if i := strings.Index(text, "a@b.co"); i >= 0 {
			out = append(out, map[string]any{"entity_type": "EMAIL_ADDRESS", "start": i, "end": i + 6, "score": 1.0, "analysis_explanation": nil})
		}
		if i := strings.Index(text, "555-0100"); i >= 0 {
			out = append(out, map[string]any{"entity_type": "PHONE_NUMBER", "start": i, "end": i + 8, "score": 0.4})
		}
		if out == nil {
			out = []map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	f.anonymizer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Text    string `json:"text"`
			Results []struct {
				EntityType string `json:"entity_type"`
				Start, End int
			} `json:"analyzer_results"`
		}
		if r.URL.Path != "/anonymize" || json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return
		}
		f.anonymized.add(in.Text)
		sort.Slice(in.Results, func(i, j int) bool { return in.Results[i].Start > in.Results[j].Start })
		out := in.Text
		for _, r := range in.Results {
			out = out[:r.Start] + "<" + r.EntityType + ">" + out[r.End:]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"text": out, "items": []any{}})
	}))
	t.Cleanup(func() { f.analyzer.Close(); f.anonymizer.Close() })
	return f
}

func (f *presidioFake) cfg(action string) config.Guardrail {
	return config.Guardrail{Name: "presidio", Type: "presidio", Stage: "both", Action: action,
		Presidio: config.GuardrailPresidio{AnalyzerURL: f.analyzer.URL, AnonymizerURL: f.anonymizer.URL}}
}

func TestPresidio(t *testing.T) {
	f := newPresidioFake(t)
	text := "mail a@b.co or call 555-0100"

	out, v := mustEngine(t, f.cfg("mask")).Select(nil).CheckInput(bg, text)
	if v.Blocked || v.Masked != 1 || out != "mail <EMAIL_ADDRESS> or call 555-0100" {
		t.Fatalf("mask: out=%q v=%+v", out, v)
	}
	if len(v.Hits) != 1 || v.Hits[0].Category != "EMAIL_ADDRESS" || v.Hits[0].Match != "" {
		t.Fatalf("hits: %+v (the 0.4 phone detection is below the 0.5 threshold)", v.Hits)
	}
	req := f.lastAnalyze.Load().(map[string]any)
	if req["language"] != "en" || req["score_threshold"] != 0.5 || req["entities"] != nil {
		t.Fatalf("analyze request: %v", req)
	}

	// lower threshold + entity filter are passed through
	c := f.cfg("mask")
	th := 0.3
	c.Presidio.ScoreThreshold, c.Presidio.Entities, c.Presidio.Language = &th, []string{"EMAIL_ADDRESS", "PHONE_NUMBER"}, "zh"
	out, v = mustEngine(t, c).Select(nil).CheckInput(bg, text)
	if out != "mail <EMAIL_ADDRESS> or call <PHONE_NUMBER>" || len(v.Hits) != 2 {
		t.Fatalf("threshold 0.3: out=%q v=%+v", out, v)
	}
	req = f.lastAnalyze.Load().(map[string]any)
	if req["language"] != "zh" || len(req["entities"].([]any)) != 2 {
		t.Fatalf("analyze request: %v", req)
	}

	// block: no anonymizer call
	before := f.anonymized.calls.Load()
	_, v = mustEngine(t, f.cfg("block")).Select(nil).CheckInput(bg, text)
	if !v.Blocked || v.Category != "EMAIL_ADDRESS" || f.anonymized.calls.Load() != before {
		t.Fatalf("block: %+v", v)
	}
	// log: hits only, text untouched
	out, v = mustEngine(t, f.cfg("log")).Select(nil).CheckInput(bg, text)
	if v.Blocked || v.Masked != 0 || out != text || len(v.Hits) != 1 || f.anonymized.calls.Load() != before {
		t.Fatalf("log: out=%q %+v", out, v)
	}
	// clean text
	if out, v := mustEngine(t, f.cfg("mask")).Select(nil).CheckInput(bg, "nothing here"); out != "nothing here" || len(v.Hits) != 0 {
		t.Fatalf("clean: %q %+v", out, v)
	}
	// mask needs the anonymizer
	c = f.cfg("mask")
	c.Presidio.AnonymizerURL = ""
	if _, err := New(cfgList(c), nil); err == nil {
		t.Fatal("mask without anonymizer_url must be rejected")
	}
	// anonymizer down -> fail closed
	f.anonymizer.Close()
	if _, v := mustEngine(t, f.cfg("mask")).Select(nil).CheckInput(bg, text); !v.Blocked || v.Category != "presidio_error" {
		t.Fatalf("anonymizer down must fail closed: %+v", v)
	}
}

func openAIFake(t *testing.T, log *fakeLog) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/moderations" || r.Header.Get("Authorization") != "Bearer sk-mod-secret" {
			http.Error(w, `{"error":{"message":"bad key sk-mod-secret"}}`, 401)
			return
		}
		var in struct{ Input, Model string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		log.add(in.Model + "|" + in.Input)
		flagged := strings.Contains(in.Input, "kill")
		score := 0.02
		if flagged {
			score = 0.97
		}
		if strings.Contains(in.Input, "borderline") {
			score = 0.4
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "modr-1", "model": in.Model, "results": []any{map[string]any{
			"flagged":         flagged,
			"categories":      map[string]bool{"violence": flagged, "hate": false},
			"category_scores": map[string]float64{"violence": score, "hate": 0.001},
		}}})
	}))
}

func openAICfg(url, action string) config.Guardrail {
	return config.Guardrail{Name: "oai", Type: "openai_moderation", Stage: "both", Action: action,
		OpenAIModeration: config.GuardrailOpenAIModeration{APIBase: url + "/v1", APIKey: "sk-mod-secret", Model: "omni-moderation-latest"}}
}

func TestOpenAIModeration(t *testing.T) {
	var log fakeLog
	srv := openAIFake(t, &log)
	defer srv.Close()
	set := mustEngine(t, openAICfg(srv.URL, "block")).Select(nil)
	if _, v := set.CheckInput(bg, "hello"); v.Blocked || len(v.Hits) != 0 {
		t.Fatalf("clean: %+v", v)
	}
	if got := log.all(); got[0] != "omni-moderation-latest|hello" {
		t.Fatalf("request: %q", got)
	}
	if _, v := set.CheckInput(bg, "kill"); !v.Blocked || v.Category != "violence" {
		t.Fatalf("flagged: %+v", v)
	}
	if _, v := set.CheckInput(bg, "borderline"); v.Blocked {
		t.Fatalf("not flagged: %+v", v)
	}
	// per-category thresholds override `flagged`
	c := openAICfg(srv.URL, "block")
	c.OpenAIModeration.Categories = map[string]float64{"violence": 0.3}
	set = mustEngine(t, c).Select(nil)
	if _, v := set.CheckInput(bg, "borderline"); !v.Blocked || v.Category != "violence" {
		t.Fatalf("threshold 0.3: %+v", v)
	}
	c.OpenAIModeration.Categories = map[string]float64{"hate": 0.5}
	if _, v := mustEngine(t, c).Select(nil).CheckInput(bg, "kill"); v.Blocked {
		t.Fatalf("only hate is configured, violence must not block: %+v", v)
	}
	// wrong key: 401 -> fail closed; the response body (which echoes the key) never reaches the verdict
	c = openAICfg(srv.URL, "block")
	c.OpenAIModeration.APIKey = "sk-wrong"
	_, v := mustEngine(t, c).Select(nil).CheckInput(bg, "hello")
	if !v.Blocked || v.Category != "openai_moderation_error" || strings.Contains(v.Message, "sk-") {
		t.Fatalf("401: %+v", v)
	}
}

// ---------- engine semantics shared by every provider ----------

func TestRemoteFailurePolicy(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer garbage.Close()
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"flagged":false,"pad":"` + strings.Repeat("x", remoteMaxResponse) + `"}]}`))
	}))
	defer huge.Close()

	mk := func(typ, url string, failOpen bool, action string) config.Guardrail {
		c := config.Guardrail{Name: "g", Type: typ, Stage: "both", Action: action}
		to := config.Duration(150 * time.Millisecond)
		c.Aliyun = config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b", Endpoint: url, Timeout: to, FailOpen: failOpen}
		c.Tencent = config.GuardrailTencent{SecretID: "a", SecretKey: "b", Endpoint: url, Timeout: to, FailOpen: failOpen}
		c.Presidio = config.GuardrailPresidio{AnalyzerURL: url, AnonymizerURL: url, Timeout: to, FailOpen: failOpen}
		c.OpenAIModeration = config.GuardrailOpenAIModeration{APIBase: url, Timeout: to, FailOpen: failOpen}
		return c
	}
	kinds := map[string]string{"aliyun_text_moderation": "aliyun", "tencent_text_moderation": "tencent", "presidio": "presidio", "openai_moderation": "openai_moderation"}
	for typ, kind := range kinds {
		for name, srv := range map[string]*httptest.Server{"503": down, "timeout": slow, "garbage": garbage, "huge": huge} {
			t.Run(typ+"/"+name, func(t *testing.T) {
				start := time.Now()
				out, v := mustEngine(t, mk(typ, srv.URL, false, "block")).Select(nil).CheckInput(bg, "text")
				if !v.Blocked || v.Category != kind+"_error" || out != "text" {
					t.Fatalf("fail closed: %+v", v)
				}
				if !strings.Contains(v.Message, "暂不可用") || strings.Contains(v.Message, "127.0.0.1") {
					t.Fatalf("message: %s", v.Message)
				}
				if time.Since(start) > time.Second {
					t.Fatalf("timeout not enforced: %v", time.Since(start))
				}
				out, v = mustEngine(t, mk(typ, srv.URL, true, "block")).Select(nil).CheckInput(bg, "text")
				if v.Blocked || out != "text" || len(v.Hits) != 1 || v.Hits[0].Category != kind+"_error" {
					t.Fatalf("fail open: %+v", v)
				}
				// action log never blocks, even when fail-closed
				if _, v = mustEngine(t, mk(typ, srv.URL, false, "log")).Select(nil).CheckInput(bg, "text"); v.Blocked || len(v.Hits) != 1 {
					t.Fatalf("log: %+v", v)
				}
				// stream path: same policy at Finish
				sc := mustEngine(t, mk(typ, srv.URL, false, "block")).Select(nil).NewStreamChecker(bg)
				sc.Feed("some output")
				if v := sc.Finish(); !v.Blocked || v.Category != kind+"_error" {
					t.Fatalf("stream fail closed: %+v", v)
				}
			})
		}
	}
}

func TestRemoteConfigValidation(t *testing.T) {
	bad := []config.Guardrail{
		{Type: "aliyun_text_moderation"},
		{Type: "aliyun_text_moderation", Action: "mask", Aliyun: config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b"}},
		{Type: "aliyun_text_moderation", Aliyun: config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b", Region: "evil.com/x"}},
		{Type: "aliyun_text_moderation", Aliyun: config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b", BlockLevel: "none"}},
		{Type: "aliyun_text_moderation", Aliyun: config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b", SignatureVersion: "v2"}},
		{Type: "tencent_text_moderation"},
		{Type: "tencent_text_moderation", Action: "mask", Tencent: config.GuardrailTencent{SecretID: "a", SecretKey: "b"}},
		{Type: "tencent_text_moderation", Tencent: config.GuardrailTencent{SecretID: "a", SecretKey: "b", Endpoint: "ftp://x"}},
		{Type: "presidio"},
		{Type: "presidio", Presidio: config.GuardrailPresidio{AnalyzerURL: "file:///etc/passwd"}},
		{Type: "openai_moderation", Action: "mask"},
		{Type: "openai_moderation", OpenAIModeration: config.GuardrailOpenAIModeration{APIBase: "nope"}},
		{Type: "openai_moderation", OpenAIModeration: config.GuardrailOpenAIModeration{Categories: map[string]float64{"x": 2}}},
		{Type: "nonsense"},
	}
	for i, c := range bad {
		if _, err := New(cfgList(c), nil); err == nil {
			t.Errorf("case %d (%s) must be rejected", i, c.Type)
		} else if strings.Contains(err.Error(), "access_key_secret=") {
			t.Errorf("case %d leaks: %v", i, err)
		}
	}
	ok := []config.Guardrail{
		{Type: "aliyun_text_moderation", Aliyun: config.GuardrailAliyun{AccessKeyID: "a", AccessKeySecret: "b"}},
		{Type: "tencent_text_moderation", Tencent: config.GuardrailTencent{SecretID: "a", SecretKey: "b"}},
		{Type: "presidio", Action: "block", Presidio: config.GuardrailPresidio{AnalyzerURL: "http://presidio:3000/"}},
		{Type: "openai_moderation"},
	}
	e := mustEngine(t, ok...)
	if a := e.guards[0].remote.(*aliyunModeration); a.endpoint != "https://green-cip.cn-shanghai.aliyuncs.com" || a.v3 {
		t.Fatalf("aliyun defaults: %+v", a.endpoint)
	}
	if p := e.guards[2].remote.(*presidio); p.analyzeURL != "http://presidio:3000/analyze" || p.anonymizeURL != "" {
		t.Fatalf("presidio urls: %q %q", p.analyzeURL, p.anonymizeURL)
	}
	if o := e.guards[3].remote.(*openAIModeration); o.url != "https://api.openai.com/v1/moderations" {
		t.Fatalf("openai url: %s", o.url)
	}
}

// A pii mask guardrail configured before a provider means the provider only sees masked content.
func TestRemoteSeesMaskedContentOnly(t *testing.T) {
	var log fakeLog
	srv := openAIFake(t, &log)
	defer srv.Close()
	set := mustEngine(t, piiCfg("mask", "phone", "email"), openAICfg(srv.URL, "block")).Select(nil)
	out, v := set.CheckInput(bg, "我的手机号是13812345678，邮箱 zhang.san@example.com")
	if v.Blocked || v.Masked != 2 {
		t.Fatalf("%+v", v)
	}
	got := log.all()
	if len(got) != 1 || strings.Contains(got[0], "13812345678") || strings.Contains(got[0], "zhang.san") {
		t.Fatalf("provider saw unmasked content: %q", got)
	}
	if !strings.HasSuffix(got[0], "|"+out) {
		t.Fatalf("provider saw %q, engine returned %q", got[0], out)
	}
}

func TestRemoteStream(t *testing.T) {
	f := newPresidioFake(t)
	var log fakeLog
	oai := openAIFake(t, &log)
	defer oai.Close()

	// A mask-action provider never masks (or blocks) a stream: hits only, and no anonymizer call.
	sc := mustEngine(t, f.cfg("mask")).Select(nil).NewStreamChecker(bg)
	if v := sc.Feed("mail a@b.co "); v.Blocked {
		t.Fatal("blocked")
	}
	v := sc.Finish()
	if v.Blocked || v.Masked != 0 || len(v.Hits) != 1 || v.Hits[0].Category != "EMAIL_ADDRESS" || f.anonymized.calls.Load() != 0 {
		t.Fatalf("stream mask: %+v (anonymizer calls %d)", v, f.anonymized.calls.Load())
	}
	if !mustEngine(t, f.cfg("mask")).Select(nil).NeedsOutputBuffering() {
		t.Fatal("presidio mask on output must request buffering")
	}

	// block: evaluated every streamHookEvery bytes and at Finish; once blocked it stays blocked.
	sc = mustEngine(t, openAICfg(oai.URL, "block")).Select(nil).NewStreamChecker(bg)
	if v := sc.Feed(strings.Repeat("ok ", 100)); v.Blocked || log.calls.Load() != 0 {
		t.Fatalf("below the evaluation interval: %+v calls=%d", v, log.calls.Load())
	}
	if v := sc.Feed(strings.Repeat("ok ", streamHookEvery/3)); v.Blocked || log.calls.Load() != 1 {
		t.Fatalf("interval reached: %+v calls=%d", v, log.calls.Load())
	}
	sc.Feed(" kill ")
	if v := sc.Finish(); !v.Blocked || v.Guardrail != "oai" || v.Category != "violence" {
		t.Fatalf("finish: %+v", v)
	}
	if v := sc.Feed("more"); !v.Blocked {
		t.Fatal("must stay blocked")
	}
}

// The default Select path (no opt-in guardrails) must stay allocation-free with providers configured.
func TestSelectZeroAllocWithRemote(t *testing.T) {
	e := mustEngine(t, piiCfg("mask"), config.Guardrail{Name: "oai", Type: "openai_moderation", DefaultOn: boolp(false)})
	if n := testing.AllocsPerRun(100, func() { _ = e.Select(nil) }); n != 0 {
		t.Fatalf("Select allocates %v", n)
	}
	// and a request that does not opt in never calls the provider
	if _, v := e.Select(nil).CheckInput(bg, "hello"); v.Blocked || len(v.Hits) != 0 {
		t.Fatalf("%+v", v)
	}
}

// ---------- real Presidio (env-gated) ----------

// TestPresidioReal runs against real presidio-analyzer / presidio-anonymizer services:
//
//	STLLM_TEST_PRESIDIO_ANALYZER_URL=http://127.0.0.1:14301 STLLM_TEST_PRESIDIO_ANONYMIZER_URL=http://127.0.0.1:14302 \
//	  go test ./internal/guardrail/ -run TestPresidioReal -v
func TestPresidioReal(t *testing.T) {
	an, anon := os.Getenv("STLLM_TEST_PRESIDIO_ANALYZER_URL"), os.Getenv("STLLM_TEST_PRESIDIO_ANONYMIZER_URL")
	if an == "" || anon == "" {
		t.Skip("STLLM_TEST_PRESIDIO_ANALYZER_URL / STLLM_TEST_PRESIDIO_ANONYMIZER_URL not set")
	}
	cfg := func(action string) config.Guardrail {
		return config.Guardrail{Name: "presidio", Type: "presidio", Stage: "both", Action: action,
			Presidio: config.GuardrailPresidio{AnalyzerURL: an, AnonymizerURL: anon, Timeout: config.Duration(10 * time.Second),
				Entities: []string{"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD"}}}
	}
	// Presidio scores a bare US phone number 0.4 and 0.75 with a context word ("phone") nearby: with the
	// default threshold (0.5) only the second form is detected, hence the wording here.
	text := "Contact John at john.smith@example.com, my phone number is 212-555-0198. Card 4111 1111 1111 1111. 中文内容保持不变。"
	out, v := mustEngine(t, cfg("mask")).Select(nil).CheckInput(bg, text)
	t.Logf("masked: %s", out)
	t.Logf("hits: %+v", v.Hits)
	if v.Blocked || v.Masked != 1 {
		t.Fatalf("verdict: %+v", v)
	}
	for _, leak := range []string{"john.smith@example.com", "212-555-0198", "4111 1111 1111 1111"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q survived masking", leak)
		}
	}
	for _, want := range []string{"<EMAIL_ADDRESS>", "<PHONE_NUMBER>", "<CREDIT_CARD>", "中文内容保持不变。", "Contact John at "} {
		if !strings.Contains(out, want) {
			t.Errorf("masked text lacks %q", want)
		}
	}
	// A bare number is below the default threshold and is caught once score_threshold is lowered.
	bare := "ring 212-555-0198 tomorrow"
	if out, _ := mustEngine(t, cfg("mask")).Select(nil).CheckInput(bg, bare); out != bare {
		t.Logf("note: bare phone number masked at the default threshold: %q", out)
	}
	low := cfg("mask")
	th := 0.3
	low.Presidio.ScoreThreshold = &th
	if out, _ := mustEngine(t, low).Select(nil).CheckInput(bg, bare); out != "ring <PHONE_NUMBER> tomorrow" {
		t.Errorf("score_threshold 0.3: %q", out)
	}
	if _, v := mustEngine(t, cfg("block")).Select(nil).CheckInput(bg, text); !v.Blocked || v.Guardrail != "presidio" {
		t.Fatalf("block: %+v", v)
	}
	if out, v := mustEngine(t, cfg("mask")).Select(nil).CheckInput(bg, "The weather is nice today."); out != "The weather is nice today." || len(v.Hits) != 0 {
		t.Fatalf("clean text changed: %q %+v", out, v)
	}
	sc := mustEngine(t, cfg("block")).Select(nil).NewStreamChecker(bg)
	sc.Feed("my email is john.smith@example.com")
	if v := sc.Finish(); !v.Blocked {
		t.Fatalf("stream: %+v", v)
	}
}
