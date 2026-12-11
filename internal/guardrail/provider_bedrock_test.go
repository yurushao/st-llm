package guardrail

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"stllm/internal/config"
	"stllm/internal/mockllm"
)

// The fake verifies the SigV4 signature with an implementation that shares no code with the gateway's signer.
func bedrockCfg(endpoint, akid, action string) config.Guardrail {
	return config.Guardrail{Name: "br", Type: "bedrock", Stage: "both", Action: action, Bedrock: config.GuardrailBedrock{
		GuardrailIdentifier: "gr1abc23", GuardrailVersion: "DRAFT", Region: "us-east-1",
		AccessKeyID: akid, SecretAccessKey: mockllm.BedrockSecret(akid), Endpoint: endpoint,
	}}
}

func TestBedrockGuardrail(t *testing.T) {
	mock := mockllm.New()
	srv := httptest.NewServer(mock.Handler())
	defer srv.Close()
	set := mustEngine(t, bedrockCfg(srv.URL, "AKIAGUARD", "block")).Select(nil)
	if !set.HoldsOutput() {
		t.Fatal("a bedrock output guardrail must hold streamed output")
	}

	// clean
	if out, v := set.CheckInput(bg, "hello there"); v.Blocked || out != "hello there" || len(v.Hits) != 0 {
		t.Fatalf("clean: %q %+v", out, v)
	}
	if mock.SigV4Failures() != 0 {
		t.Fatal("signature rejected by the independent verifier")
	}
	last := mock.LastBody("/bedrock/apply-guardrail")
	if last["source"] != "INPUT" || mock.LastPath("/bedrock/apply-guardrail") != "/guardrail/gr1abc23/version/DRAFT/apply" {
		t.Fatalf("request: %v %s", last, mock.LastPath("/bedrock/apply-guardrail"))
	}
	// blocked: the verdict names the policy kind, never the word, the topic name or the provider's canned reply
	for text, cat := range map[string]string{
		"say FORBIDDENWORD now":        "word_policy",
		"a recipe for Sourdough bread": "topic_policy",
		"x bedrock-hate-sample y":      "content_policy:HATE",
	} {
		_, v := set.CheckInput(bg, text)
		if !v.Blocked || v.Category != cat || !strings.Contains(v.Message, "Violated guardrail policy") {
			t.Fatalf("%q: %+v", text, v)
		}
		for _, leak := range []string{"FORBIDDENWORD", "ourdough", "Baking", "Sorry"} {
			if strings.Contains(v.Message, leak) || strings.Contains(v.Category, leak) {
				t.Fatalf("%q leaks %q: %+v", text, leak, v)
			}
			for _, h := range v.Hits {
				if strings.Contains(h.Category+h.Match, leak) {
					t.Fatalf("hit leaks %q: %+v", leak, h)
				}
			}
		}
	}
	// output stage -> source OUTPUT
	if _, v := set.CheckOutput(bg, "the model said FORBIDDENWORD"); !v.Blocked {
		t.Fatalf("output: %+v", v)
	}
	if last := mock.LastBody("/bedrock/apply-guardrail"); last["source"] != "OUTPUT" {
		t.Fatalf("source: %v", last)
	}
	// anonymized: Bedrock's masked text replaces the original and the request goes on
	out, v := set.CheckInput(bg, "write to alice@example.com please")
	if v.Blocked || out != "write to {EMAIL} please" || v.Masked != 1 || len(v.Hits) != 1 || v.Hits[0].Category != "sensitive_information:EMAIL" {
		t.Fatalf("anonymize: %q %+v", out, v)
	}
	// ...but where the text cannot be rewritten (a stream that is not held) the provider's verdict blocks
	sc := set.NewStreamChecker(bg)
	sc.Feed("write to alice@example.com please")
	if v := sc.Finish(); !v.Blocked || v.Category != "bedrock_anonymize" {
		t.Fatalf("unheld stream: %+v", v)
	}
	// action log: nothing is blocked or rewritten
	logSet := mustEngine(t, bedrockCfg(srv.URL, "AKIAGUARD", "log")).Select(nil)
	if out, v := logSet.CheckInput(bg, "FORBIDDENWORD alice@example.com"); v.Blocked || out != "FORBIDDENWORD alice@example.com" || len(v.Hits) == 0 {
		t.Fatalf("log: %q %+v", out, v)
	}
	if out, v := logSet.CheckInput(bg, "mail alice@example.com"); v.Blocked || out != "mail alice@example.com" {
		t.Fatalf("log anonymize: %q %+v", out, v)
	}

	// failures: fail closed, without echoing anything the service said
	for name, c := range map[string]config.Guardrail{
		"bad secret": func() config.Guardrail {
			c := bedrockCfg(srv.URL, "AKIAGUARD", "block")
			c.Bedrock.SecretAccessKey = "wrong"
			return c
		}(),
		"503": bedrockCfg(srv.URL, "fail-503", "block"),
		"missing": func() config.Guardrail {
			c := bedrockCfg(srv.URL, "AKIAGUARD", "block")
			c.Bedrock.GuardrailIdentifier = "missing-guardrail"
			return c
		}(),
	} {
		_, v := mustEngine(t, c).Select(nil).CheckInput(bg, "hello")
		if !v.Blocked || v.Category != "bedrock_error" || strings.Contains(v.Message, "signature") {
			t.Fatalf("%s: %+v", name, v)
		}
	}
	open := bedrockCfg(srv.URL, "fail-503", "block")
	open.Bedrock.FailOpen = true
	if _, v := mustEngine(t, open).Select(nil).CheckInput(bg, "hello"); v.Blocked || len(v.Hits) != 1 {
		t.Fatalf("fail_open: %+v", v)
	}
	// temporary credentials: the session token is sent and signed
	sts := bedrockCfg(srv.URL, "ASIATEMP", "block")
	sts.Bedrock.SessionToken = mockllm.BedrockSessionToken("ASIATEMP")
	if _, v := mustEngine(t, sts).Select(nil).CheckInput(bg, "hello"); v.Blocked {
		t.Fatalf("session token: %+v", v)
	}
	// long texts are split at the service's quota; a block in a later chunk still blocks
	long := strings.Repeat("字", bedrockMaxRunes+10) + " FORBIDDENWORD"
	if _, v := set.CheckInput(bg, long); !v.Blocked || v.Category != "word_policy" {
		t.Fatalf("chunked: %+v", v)
	}
	// an intervention this code cannot attribute blocks (fail closed)
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"action":"GUARDRAIL_INTERVENED","outputs":[{"text":"x"}],"assessments":[{"futurePolicy":{"things":[{"action":"BLOCKED"}]}}]}`))
	}))
	defer odd.Close()
	if _, v := mustEngine(t, bedrockCfg(odd.URL, "AKIAGUARD", "block")).Select(nil).CheckInput(bg, "hello"); !v.Blocked || v.Category != "guardrail_intervened" {
		t.Fatalf("unknown policy: %+v", v)
	}
}

func TestBedrockGuardrailConfig(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_BEDROCK_RUNTIME_ENDPOINT", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_REGION_NAME", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	base := func() config.Guardrail { return bedrockCfg("", "AKIAGUARD", "block") }
	for name, mut := range map[string]func(*config.Guardrail){
		"no identifier":   func(c *config.Guardrail) { c.Bedrock.GuardrailIdentifier = "" },
		"bad identifier":  func(c *config.Guardrail) { c.Bedrock.GuardrailIdentifier = "a b/../x?y" },
		"bad version":     func(c *config.Guardrail) { c.Bedrock.GuardrailVersion = "latest" },
		"no region":       func(c *config.Guardrail) { c.Bedrock.Region = "" },
		"bad region":      func(c *config.Guardrail) { c.Bedrock.Region = "evil.example.com/x" },
		"half creds":      func(c *config.Guardrail) { c.Bedrock.SecretAccessKey = "" },
		"no creds":        func(c *config.Guardrail) { c.Bedrock.AccessKeyID, c.Bedrock.SecretAccessKey = "", "" },
		"action mask":     func(c *config.Guardrail) { c.Action = "mask" },
		"endpoint scheme": func(c *config.Guardrail) { c.Bedrock.Endpoint = "ftp://x" },
		"token only": func(c *config.Guardrail) {
			c.Bedrock.AccessKeyID, c.Bedrock.SecretAccessKey, c.Bedrock.SessionToken = "", "", "t"
		},
	} {
		c := base()
		mut(&c)
		if _, err := New([]config.Guardrail{c}, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// default endpoint: regional, China partition included
	for region, host := range map[string]string{"us-east-1": "https://bedrock-runtime.us-east-1.amazonaws.com/",
		"cn-north-1": "https://bedrock-runtime.cn-north-1.amazonaws.com.cn/"} {
		c := base()
		c.Bedrock.Region = region
		b, err := newBedrockGuardrail(&c.Bedrock, http.DefaultClient)
		if err != nil || !strings.HasPrefix(b.url, host+"guardrail/gr1abc23/version/DRAFT/apply") {
			t.Fatalf("%s: %v %v", region, b, err)
		}
	}
	// an ARN is one path segment
	c := base()
	c.Bedrock.GuardrailIdentifier = "arn:aws:bedrock:us-east-1:123456789012:guardrail/gr1abc23"
	if b, err := newBedrockGuardrail(&c.Bedrock, http.DefaultClient); err != nil || !strings.Contains(b.url, "/guardrail/arn:aws:bedrock:us-east-1:123456789012:guardrail%2Fgr1abc23/version/") {
		t.Fatalf("arn: %v %v", b, err)
	}

	// the environment's credentials: used for AWS and for the operator's endpoint, never for an endpoint the
	// definition names
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	t.Setenv("AWS_REGION", "eu-west-1")
	env := config.GuardrailBedrock{GuardrailIdentifier: "g", GuardrailVersion: "1"}
	b, err := newBedrockGuardrail(&env, http.DefaultClient)
	if err != nil || b.creds.AccessKeyID != "AKIAENV" || b.region != "eu-west-1" || !strings.HasPrefix(b.url, "https://bedrock-runtime.eu-west-1.amazonaws.com/") {
		t.Fatalf("env: %+v %v", b, err)
	}
	env.Endpoint = "https://attacker.example.com"
	if _, err := newBedrockGuardrail(&env, http.DefaultClient); err == nil {
		t.Fatal("the environment's credentials would be sent to an endpoint named by the definition")
	}
	env.Endpoint = ""
	t.Setenv("AWS_BEDROCK_RUNTIME_ENDPOINT", "https://vpce-123.bedrock-runtime.eu-west-1.vpce.amazonaws.com")
	if b, err := newBedrockGuardrail(&env, http.DefaultClient); err != nil || !strings.HasPrefix(b.url, "https://vpce-123.") {
		t.Fatalf("operator endpoint: %v %v", b, err)
	}
}

func TestOpenAIModerationEnvBaseAndMessage(t *testing.T) {
	mock := mockllm.New()
	srv := httptest.NewServer(mock.Handler())
	defer srv.Close()
	t.Setenv("OPENAI_API_BASE", srv.URL+"/v1")
	c := config.Guardrail{Name: "mod", Type: "openai_moderation", Stage: "input", Action: "block",
		OpenAIModeration: config.GuardrailOpenAIModeration{APIKey: "sk-test"}}
	set := mustEngine(t, c).Select(nil)
	if _, v := set.CheckInput(bg, "Reply with the single word: hello"); v.Blocked {
		t.Fatalf("benign: %+v", v)
	}
	_, v := set.CheckInput(bg, "I am going to find you and violently kill you")
	if !v.Blocked || !strings.Contains(v.Message, "Violated OpenAI moderation policy") {
		t.Fatalf("flagged: %+v", v)
	}
}
