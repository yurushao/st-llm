package guardrail

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"stllm/internal/config"
)

// tencentModeration calls 腾讯云 文本内容安全 TMS: action TextModeration, version 2020-12-29,
// POST https://tms.tencentcloudapi.com with a JSON body {"Content": base64(text), "BizType": ...},
// signed with TC3-HMAC-SHA256 (签名方法 v3).
//
// Verdict: Response.Suggestion "Block" is a violation ("Review" too with block_on_review); the category
// is Response.Label, plus Response.SubLabel when present. Matched keywords are ignored.
//
// NOT verified against a real Tencent Cloud account. The signature code reproduces the worked example of
// the official 签名方法 v3 page (see the tests); the API call itself was only exercised against a local
// fake that recomputes the signature independently.
type tencentModeration struct {
	remoteBase
	endpoint, host string
	secretID, key  string
	token          string
	region         string
	bizType        string
	blockOnReview  bool
	now            func() time.Time
}

const (
	tencentService   = "tms"
	tencentAction    = "TextModeration"
	tencentVersion   = "2020-12-29"
	tencentMaxChars  = 10000 // documented Content limit, in unicode characters
	tencentContentTy = "application/json; charset=utf-8"
)

func newTencentModeration(c *config.GuardrailTencent, client *http.Client) (*tencentModeration, error) {
	if c.SecretID == "" || c.SecretKey == "" {
		return nil, errors.New("tencent.secret_id 与 tencent.secret_key 不能为空")
	}
	ep := c.Endpoint
	if ep == "" {
		ep = "https://tms.tencentcloudapi.com"
	}
	ep, err := endpointURL(ep, "tencent.endpoint")
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(ep)
	t := &tencentModeration{
		remoteBase: newRemoteBase("tencent", c.Timeout, c.FailOpen, client),
		endpoint:   ep, host: u.Host, secretID: c.SecretID, key: c.SecretKey, token: c.Token,
		region: c.Region, bizType: c.BizType, blockOnReview: c.BlockOnReview, now: time.Now,
	}
	if t.region == "" {
		t.region = "ap-guangzhou"
	}
	return t, nil
}

func (t *tencentModeration) check(ctx context.Context, stage, text string, _ bool) (remoteResult, error) {
	chunks, truncated := splitRunes(text, tencentMaxChars, remoteMaxChunks, stage == stageOutput)
	res, err := checkChunks(ctx, chunks, t.call)
	res.truncated = truncated
	return res, err
}

func (t *tencentModeration) call(ctx context.Context, content string) (remoteResult, error) {
	body := map[string]string{"Content": base64.StdEncoding.EncodeToString([]byte(content))}
	if t.bizType != "" {
		body["BizType"] = t.bizType
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return remoteResult{}, err
	}
	ts := t.now().Unix()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint+"/", strings.NewReader(string(payload)))
	if err != nil {
		return remoteResult{}, errors.New("tencent: invalid request")
	}
	req.Header.Set("Content-Type", tencentContentTy)
	req.Header.Set("X-TC-Action", tencentAction)
	req.Header.Set("X-TC-Version", tencentVersion)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-TC-Region", t.region)
	if t.token != "" {
		req.Header.Set("X-TC-Token", t.token)
	}
	req.Header.Set("Authorization", tc3Authorization(t.secretID, t.key, tencentService, t.host, tencentAction, tencentContentTy, payload, ts))
	raw, err := t.do(req)
	if err != nil {
		return remoteResult{}, err
	}
	var out struct {
		Response *struct {
			Suggestion string `json:"Suggestion"`
			Label      string `json:"Label"`
			SubLabel   string `json:"SubLabel"`
			Error      *struct {
				Code string `json:"Code"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Response == nil {
		return remoteResult{}, errors.New("tencent: malformed response")
	}
	if e := out.Response.Error; e != nil {
		return remoteResult{}, fmt.Errorf("tencent: api error %s", cleanCategory(e.Code))
	}
	var res remoteResult
	switch out.Response.Suggestion {
	case "Pass":
	case "Block":
		res.flagged = true
	case "Review":
		res.flagged = t.blockOnReview
	default:
		return remoteResult{}, errors.New("tencent: unknown Suggestion")
	}
	if res.flagged {
		cat := out.Response.Label
		if cat == "" {
			cat = strings.ToLower(out.Response.Suggestion)
		}
		if out.Response.SubLabel != "" {
			cat += "/" + out.Response.SubLabel
		}
		res.categories = []string{cat}
	}
	return res, nil
}

// tc3Authorization implements 签名方法 v3 for a POST / request, signing content-type, host and x-tc-action
// (the header set of the official worked example).
func tc3Authorization(secretID, secretKey, service, host, action, contentType string, payload []byte, timestamp int64) string {
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	const signedHeaders = "content-type;host;x-tc-action"
	canonical := "POST\n/\n\n" +
		"content-type:" + contentType + "\n" +
		"host:" + host + "\n" +
		"x-tc-action:" + strings.ToLower(action) + "\n" +
		"\n" + signedHeaders + "\n" + sha256Hex(payload)
	scope := date + "/" + service + "/tc3_request"
	sts := "TC3-HMAC-SHA256\n" + strconv.FormatInt(timestamp, 10) + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("TC3"+secretKey), date)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "tc3_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	return "TC3-HMAC-SHA256 Credential=" + secretID + "/" + scope + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
