package guardrail

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"stllm/internal/config"
)

// aliyunModeration calls 阿里云内容安全 文本审核增强版 PLUS: action TextModerationPlus, version 2022-03-02,
// POST https://green-cip.<region>.aliyuncs.com with Service and ServiceParameters ({"content": ...}).
//
// Sources: the product page "文本审核增强版PLUS服务" (parameters, services, limits, response) and its
// "HTTPS原生调用" guide (Signature Version 1.0, HMAC-SHA1); "V3版本请求体&签名机制" for ACS3-HMAC-SHA256.
//
// Verdict: Data.RiskLevel (none < low < medium < high) at or above block_level is a violation; the
// categories are the Data.Result[].Label values (minus "nonLabel"). The provider's suggested answer
// (Data.Advice) and matched risk words are ignored: they would echo the content into logs.
//
// NOT verified against a real Alibaba Cloud account: only against a local fake that recomputes the
// signature independently. In particular, sending the RPC parameters in a form body (instead of the query
// string the guide's example shows) follows the general RPC convention and is unconfirmed for green-cip.
type aliyunModeration struct {
	remoteBase
	endpoint, host string
	keyID, secret  string
	token          string
	inSvc, outSvc  string
	inMax, outMax  int
	blockLevel     int
	v3             bool
	now            func() time.Time
	nonce          func() string
}

const (
	aliyunAction  = "TextModerationPlus"
	aliyunVersion = "2022-03-02"
)

var aliyunLevels = map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3}

func newAliyunModeration(c *config.GuardrailAliyun, client *http.Client) (*aliyunModeration, error) {
	if c.AccessKeyID == "" || c.AccessKeySecret == "" {
		return nil, errors.New("aliyun.access_key_id 与 aliyun.access_key_secret 不能为空")
	}
	ep := c.Endpoint
	if ep == "" {
		region := c.Region
		if region == "" {
			region = "cn-shanghai"
		}
		for _, ch := range region {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return nil, fmt.Errorf("aliyun.region %q 无效", region)
			}
		}
		ep = "https://green-cip." + region + ".aliyuncs.com"
	}
	ep, err := endpointURL(ep, "aliyun.endpoint")
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(ep)
	a := &aliyunModeration{
		remoteBase: newRemoteBase("aliyun", c.Timeout, c.FailOpen, client),
		endpoint:   ep, host: u.Host, keyID: c.AccessKeyID, secret: c.AccessKeySecret, token: c.SecurityToken,
		inSvc: c.InputService, outSvc: c.OutputService, blockLevel: 3,
		now: time.Now, nonce: randomNonce,
	}
	if a.inSvc == "" {
		a.inSvc = "llm_query_moderation"
	}
	if a.outSvc == "" {
		a.outSvc = "llm_response_moderation"
	}
	a.inMax, a.outMax = 2000, 5000 // documented limits of the two default services
	if c.MaxChars > 0 {
		a.inMax, a.outMax = c.MaxChars, c.MaxChars
	}
	if c.BlockLevel != "" {
		lv, ok := aliyunLevels[strings.ToLower(c.BlockLevel)]
		if !ok || lv == 0 {
			return nil, fmt.Errorf("aliyun.block_level %q 无效（可选 high、medium、low）", c.BlockLevel)
		}
		a.blockLevel = lv
	}
	switch strings.ToLower(c.SignatureVersion) {
	case "", "v1", "1.0":
	case "v3", "acs3":
		a.v3 = true
	default:
		return nil, fmt.Errorf("aliyun.signature_version %q 无效（可选 v1、v3）", c.SignatureVersion)
	}
	return a, nil
}

func randomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (a *aliyunModeration) check(ctx context.Context, stage, text string, _ bool) (remoteResult, error) {
	svc, maxChars := a.inSvc, a.inMax
	if stage == stageOutput {
		svc, maxChars = a.outSvc, a.outMax
	}
	chunks, truncated := splitRunes(text, maxChars, remoteMaxChunks, stage == stageOutput)
	res, err := checkChunks(ctx, chunks, func(ctx context.Context, chunk string) (remoteResult, error) {
		return a.call(ctx, svc, chunk)
	})
	res.truncated = truncated
	return res, err
}

func (a *aliyunModeration) call(ctx context.Context, service, content string) (remoteResult, error) {
	sp, err := json.Marshal(map[string]string{"content": content})
	if err != nil {
		return remoteResult{}, err
	}
	var req *http.Request
	if a.v3 {
		req, err = a.requestV3(ctx, service, string(sp))
	} else {
		req, err = a.requestV1(ctx, service, string(sp))
	}
	if err != nil {
		return remoteResult{}, errors.New("aliyun: invalid request")
	}
	raw, err := a.do(req)
	if err != nil {
		return remoteResult{}, err
	}
	var out struct {
		Code json.Number `json:"Code"`
		Data *struct {
			RiskLevel string `json:"RiskLevel"`
			Result    []struct {
				Label string `json:"Label"`
			} `json:"Result"`
		} `json:"Data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return remoteResult{}, errors.New("aliyun: malformed response")
	}
	if out.Code.String() != "200" {
		return remoteResult{}, fmt.Errorf("aliyun: api code %s", cleanCategory(out.Code.String()))
	}
	if out.Data == nil {
		return remoteResult{}, errors.New("aliyun: response without Data")
	}
	lv, ok := aliyunLevels[strings.ToLower(out.Data.RiskLevel)]
	if !ok {
		return remoteResult{}, errors.New("aliyun: unknown RiskLevel")
	}
	var res remoteResult
	if lv >= a.blockLevel {
		res.flagged = true
		for _, r := range out.Data.Result {
			if r.Label != "" && r.Label != "nonLabel" {
				res.categories = append(res.categories, r.Label)
			}
		}
		if len(res.categories) == 0 {
			res.categories = []string{"risk_" + strings.ToLower(out.Data.RiskLevel)}
		}
	}
	return res, nil
}

// ---- Signature Version 1.0 (RPC, HMAC-SHA1) ----

func (a *aliyunModeration) requestV1(ctx context.Context, service, serviceParams string) (*http.Request, error) {
	p := map[string]string{
		"Format": "JSON", "Version": aliyunVersion, "AccessKeyId": a.keyID,
		"SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0", "SignatureNonce": a.nonce(),
		"Timestamp": a.now().UTC().Format("2006-01-02T15:04:05Z"),
		"Action":    aliyunAction, "Service": service, "ServiceParameters": serviceParams,
	}
	if a.token != "" {
		p["SecurityToken"] = a.token
	}
	p["Signature"] = aliyunSignV1(http.MethodPost, p, a.secret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/", strings.NewReader(aliyunCanonicalQuery(p)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// aliyunSignV1: StringToSign = Method & percentEncode("/") & percentEncode(sorted, percent-encoded
// parameters); signature = Base64(HMAC-SHA1(AccessKeySecret + "&", StringToSign)).
func aliyunSignV1(method string, params map[string]string, secret string) string {
	sts := method + "&%2F&" + aliyunPercentEncode(aliyunCanonicalQuery(params))
	m := hmac.New(sha1.New, []byte(secret+"&"))
	m.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func aliyunCanonicalQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(aliyunPercentEncode(k))
		b.WriteByte('=')
		b.WriteString(aliyunPercentEncode(params[k]))
	}
	return b.String()
}

// aliyunPercentEncode is RFC 3986 encoding: A-Z a-z 0-9 - _ . ~ stay, everything else is %XX (uppercase),
// space is %20.
func aliyunPercentEncode(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexd[c>>4])
		b.WriteByte(hexd[c&15])
	}
	return b.String()
}

// ---- Signature V3 (ACS3-HMAC-SHA256) ----

func (a *aliyunModeration) requestV3(ctx context.Context, service, serviceParams string) (*http.Request, error) {
	body := aliyunCanonicalQuery(map[string]string{"Service": service, "ServiceParameters": serviceParams})
	sum := sha256.Sum256([]byte(body))
	hdr := map[string]string{
		"host":                  a.host,
		"content-type":          "application/x-www-form-urlencoded",
		"x-acs-action":          aliyunAction,
		"x-acs-version":         aliyunVersion,
		"x-acs-date":            a.now().UTC().Format("2006-01-02T15:04:05Z"),
		"x-acs-signature-nonce": a.nonce(),
		"x-acs-content-sha256":  hex.EncodeToString(sum[:]),
	}
	if a.token != "" {
		hdr["x-acs-security-token"] = a.token
	}
	auth := aliyunAuthV3(http.MethodPost, "/", nil, hdr, a.keyID, a.secret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", auth)
	return req, nil
}

// aliyunAuthV3 builds the Authorization header. headers has lowercase names and must contain host and
// x-acs-content-sha256; host, content-type and every x-acs-* header are signed.
func aliyunAuthV3(method, path string, query map[string]string, headers map[string]string, keyID, secret string) string {
	names := make([]string, 0, len(headers))
	for k := range headers {
		if k == "host" || k == "content-type" || strings.HasPrefix(k, "x-acs-") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	var canon strings.Builder
	canon.WriteString(method + "\n" + path + "\n" + aliyunCanonicalQuery(query) + "\n")
	for _, k := range names {
		canon.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signed := strings.Join(names, ";")
	canon.WriteString("\n" + signed + "\n" + headers["x-acs-content-sha256"])
	sum := sha256.Sum256([]byte(canon.String()))
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("ACS3-HMAC-SHA256\n" + hex.EncodeToString(sum[:])))
	return "ACS3-HMAC-SHA256 Credential=" + keyID + ",SignedHeaders=" + signed + ",Signature=" + hex.EncodeToString(m.Sum(nil))
}
