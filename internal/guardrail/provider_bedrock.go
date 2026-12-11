package guardrail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/sigv4"
)

// bedrockGuardrail calls Amazon Bedrock Guardrails through the standalone ApplyGuardrail API:
//
//	POST {endpoint}/guardrail/{guardrailIdentifier}/version/{guardrailVersion}/apply     (SigV4, service "bedrock")
//	{"source": "INPUT" | "OUTPUT", "content": [{"text": {"text": "<text>"}}]}
//	-> {"action": "NONE" | "GUARDRAIL_INTERVENED", "outputs": [{"text": "..."}], "assessments": [{...}]}
//
// Verdict (LiteLLM's reading of the answer): the text violates the guardrail when Bedrock intervened and an
// assessment carries action BLOCKED. When Bedrock intervened only to anonymize (sensitive-information
// policy with action ANONYMIZED) the text is replaced by Bedrock's masked output and the request goes on.
// An intervention this code cannot attribute to either (a policy type it does not know) blocks: fail closed.
//
// Categories name the policy kind and, where Bedrock uses a fixed vocabulary, the type (content_policy:HATE,
// sensitive_information:EMAIL, word_policy:PROFANITY). Names an administrator chose — denied topics, custom
// words, regex names — and matched text are never reported: they would echo the very content the guardrail
// exists to keep out of responses and logs.
//
// Credentials: the definition's own (aws_access_key_id / aws_secret_access_key / aws_session_token), else
// the gateway's environment (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN). The
// environment's credentials are only ever sent to the regional AWS endpoint or to the endpoint the operator
// set in AWS_BEDROCK_RUNTIME_ENDPOINT — never to an endpoint named by the definition, which could be
// anybody's server (a session token travels in a header).
//
// On streamed output the whole response is held back until it was judged (see Set.HoldsOutput): Bedrock
// judges complete texts, and a verdict that arrives after the text was delivered protects nothing.
type bedrockGuardrail struct {
	remoteBase
	url      string
	region   string
	creds    sigv4.Credentials
	maxRunes int
	now      func() time.Time
}

// bedrockMaxRunes is ApplyGuardrail's default quota: 25 text units of 1000 characters per call.
const bedrockMaxRunes = 25000

var (
	awsRegionRe        = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	bedrockGuardrailID = regexp.MustCompile(`^[A-Za-z0-9:/_.-]+$`)
	bedrockVersionRe   = regexp.MustCompile(`^(DRAFT|[1-9][0-9]{0,7})$`)
)

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func newBedrockGuardrail(c *config.GuardrailBedrock, client *http.Client) (*bedrockGuardrail, error) {
	if len(c.GuardrailIdentifier) > 2048 || !bedrockGuardrailID.MatchString(c.GuardrailIdentifier) {
		return nil, errors.New("bedrock.guardrail_identifier (guardrailIdentifier) 无效: 需要护栏 ID 或 ARN")
	}
	if !bedrockVersionRe.MatchString(c.GuardrailVersion) {
		return nil, errors.New("bedrock.guardrail_version (guardrailVersion) 必须是 DRAFT 或版本号")
	}
	region := strings.ToLower(strings.TrimSpace(c.Region))
	if region == "" {
		region = strings.ToLower(firstEnv("AWS_REGION", "AWS_REGION_NAME", "AWS_DEFAULT_REGION"))
	}
	if !awsRegionRe.MatchString(region) {
		return nil, errors.New("bedrock 需要有效的 aws_region_name (如 us-east-1; 也可设置环境变量 AWS_REGION)")
	}
	b := &bedrockGuardrail{
		remoteBase: newRemoteBase("bedrock", c.Timeout, c.FailOpen, client),
		region:     region, maxRunes: bedrockMaxRunes, now: time.Now,
	}
	if (c.AccessKeyID == "") != (c.SecretAccessKey == "") {
		return nil, errors.New("bedrock: aws_access_key_id 与 aws_secret_access_key 必须同时设置")
	}
	endpoint := strings.TrimSpace(c.Endpoint)
	if c.AccessKeyID != "" {
		b.creds = sigv4.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}
		if endpoint == "" {
			endpoint = firstEnv("AWS_BEDROCK_RUNTIME_ENDPOINT")
		}
	} else {
		if c.SessionToken != "" {
			return nil, errors.New("bedrock: aws_session_token 需要与 aws_access_key_id / aws_secret_access_key 一起设置")
		}
		if endpoint != "" {
			return nil, errors.New("bedrock: 设置了 aws_bedrock_runtime_endpoint 时必须同时提供 aws_access_key_id / aws_secret_access_key " +
				"(the gateway's own AWS credentials are never sent to an endpoint named by a guardrail definition)")
		}
		b.creds = sigv4.Credentials{AccessKeyID: firstEnv("AWS_ACCESS_KEY_ID"), SecretAccessKey: firstEnv("AWS_SECRET_ACCESS_KEY"),
			SessionToken: firstEnv("AWS_SESSION_TOKEN")}
		if b.creds.AccessKeyID == "" || b.creds.SecretAccessKey == "" {
			return nil, errors.New("bedrock: 未找到 AWS 凭证 (请设置 aws_access_key_id / aws_secret_access_key, 或环境变量 AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)")
		}
		endpoint = firstEnv("AWS_BEDROCK_RUNTIME_ENDPOINT")
	}
	if endpoint == "" {
		suffix := "amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			suffix = "amazonaws.com.cn"
		}
		endpoint = "https://bedrock-runtime." + region + "." + suffix
	}
	base, err := endpointURL(endpoint, "bedrock.aws_bedrock_runtime_endpoint")
	if err != nil {
		return nil, err
	}
	b.url = base + "/guardrail/" + url.PathEscape(c.GuardrailIdentifier) + "/version/" + url.PathEscape(c.GuardrailVersion) + "/apply"
	return b, nil
}

// holdOutput: see the type comment.
func (b *bedrockGuardrail) holdOutput() bool { return true }

func (b *bedrockGuardrail) blockMessage(stage string) string {
	subject := "请求内容"
	if stage == stageOutput {
		subject = "模型输出"
	}
	return subject + "触发了 Bedrock 护栏策略, 已被拦截 (Violated guardrail policy)"
}

type bedrockAction struct {
	Type   string `json:"type"`
	Action string `json:"action"`
}

type bedrockResponse struct {
	Action  string `json:"action"`
	Outputs []struct {
		Text *string `json:"text"`
	} `json:"outputs"`
	Assessments []map[string]json.RawMessage `json:"assessments"`
}

// bedrockPolicies maps an assessment key to the category prefix and the lists under it. typed lists carry
// a `type` from Bedrock's own vocabulary; the others only administrator-chosen names.
var bedrockPolicies = map[string]struct {
	category string
	typed    []string
	untyped  []string
}{
	"topicPolicy":                {"topic_policy", nil, []string{"topics"}},
	"contentPolicy":              {"content_policy", []string{"filters"}, nil},
	"wordPolicy":                 {"word_policy", []string{"managedWordLists"}, []string{"customWords"}},
	"sensitiveInformationPolicy": {"sensitive_information", []string{"piiEntities"}, []string{"regexes"}},
	"contextualGroundingPolicy":  {"contextual_grounding", []string{"filters"}, nil},
}

var bedrockTypeRe = regexp.MustCompile(`^[A-Z0-9_]{1,48}$`)

// verdict reads the assessments: whether anything was blocked or anonymized, and the categories.
func (r *bedrockResponse) verdict() (blocked, anonymized bool, cats []string) {
	seen := map[string]bool{}
	note := func(c string) {
		if !seen[c] {
			seen[c] = true
			cats = append(cats, c)
		}
	}
	for _, as := range r.Assessments {
		for key, raw := range as {
			p, known := bedrockPolicies[key]
			if !known {
				continue
			}
			var lists map[string][]bedrockAction
			if json.Unmarshal(raw, &lists) != nil {
				continue
			}
			scan := func(names []string, typed bool) {
				for _, n := range names {
					for _, it := range lists[n] {
						switch it.Action {
						case "BLOCKED":
							blocked = true
						case "ANONYMIZED":
							anonymized = true
						default:
							continue // NONE / detected only
						}
						if typed && bedrockTypeRe.MatchString(it.Type) {
							note(p.category + ":" + it.Type)
						} else {
							note(p.category)
						}
					}
				}
			}
			scan(p.typed, true)
			scan(p.untyped, false)
		}
	}
	return blocked, anonymized, cats
}

func (b *bedrockGuardrail) check(ctx context.Context, stage, text string, wantMask bool) (remoteResult, error) {
	chunks, truncated := splitRunes(text, b.maxRunes, remoteMaxChunks, false)
	res := remoteResult{truncated: truncated}
	var masked strings.Builder
	changed := false
	for _, chunk := range chunks {
		r, err := b.apply(ctx, stage, chunk)
		if err != nil {
			return remoteResult{}, err
		}
		out := chunk
		if r.Action == "GUARDRAIL_INTERVENED" {
			blocked, anonymized, cats := r.verdict()
			res.categories = append(res.categories, cats...)
			if blocked || !anonymized {
				res.flagged = true
				if len(res.categories) == 0 {
					res.categories = []string{"guardrail_intervened"}
				}
				return res, nil
			}
			if len(r.Outputs) == 0 || r.Outputs[0].Text == nil {
				return remoteResult{}, errors.New("bedrock: malformed response")
			}
			var sb strings.Builder
			for _, o := range r.Outputs {
				if o.Text != nil {
					sb.WriteString(*o.Text)
				}
			}
			out, changed = sb.String(), true
		} else if r.Action != "NONE" {
			return remoteResult{}, errors.New("bedrock: malformed response")
		}
		masked.WriteString(out)
	}
	if changed {
		if truncated {
			// Part of the text was never seen by Bedrock and the masked rendering only covers the rest.
			return remoteResult{}, errors.New("bedrock: text too long to anonymize")
		}
		m := masked.String()
		res.masked = &m
	}
	return res, nil
}

func (b *bedrockGuardrail) apply(ctx context.Context, stage, text string) (*bedrockResponse, error) {
	source := "INPUT"
	if stage == stageOutput {
		source = "OUTPUT"
	}
	body, err := json.Marshal(map[string]any{"source": source, "content": []any{map[string]any{"text": map[string]any{"text": text}}}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("bedrock: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if err := sigv4.Sign(req, sigv4.HashPayload(body), b.creds, sigv4.Options{Region: b.region, Service: "bedrock"}, b.now()); err != nil {
		return nil, errors.New("bedrock: cannot sign request")
	}
	raw, err := b.do(req)
	if err != nil {
		return nil, err
	}
	var out bedrockResponse
	if err := json.Unmarshal(raw, &out); err != nil || out.Action == "" {
		return nil, fmt.Errorf("bedrock: malformed response")
	}
	return &out, nil
}
