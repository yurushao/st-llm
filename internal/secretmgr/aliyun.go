package secretmgr

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AliyunKMSConfig configures a resolver for 阿里云 KMS 凭据管家 (Secrets Manager), OpenAPI
// Kms/2016-01-20, operation GetSecretValue, signed with the V3 scheme (ACS3-HMAC-SHA256).
//
// References name the secret; the field selects a key of the JSON object stored as SecretData, or
// "_raw" for the whole SecretData string:
//
//	aliyun_kms/stllm-openai#api_key     SecretData = {"api_key":"sk-..."}
//	aliyun_kms/stllm-master#_raw        SecretData = "the-master-key"
//
// Always the current version (ACSCurrent) is read.
type AliyunKMSConfig struct {
	Name            string // scheme, default "aliyun_kms"
	Region          string // e.g. cn-hangzhou; the endpoint defaults to https://kms.<region>.aliyuncs.com
	Endpoint        string // overrides the endpoint (VPC endpoint, dedicated KMS instance gateway)
	AccessKeyID     string
	AccessKeySecret string
	SecurityToken   string // optional STS token
	Timeout         time.Duration
	CacheTTL        time.Duration
	Logger          *slog.Logger
	HTTPClient      *http.Client
}

const (
	aliyunKMSVersion = "2016-01-20"
	aliyunAlgorithm  = "ACS3-HMAC-SHA256"
	emptySHA256      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type aliyunKMS struct {
	*cached
	cfg      AliyunKMSConfig
	endpoint *url.URL
	client   *http.Client
	now      func() time.Time
	nonce    func() string
}

// NewAliyunKMS validates cfg and returns the resolver. It does not contact the service.
func NewAliyunKMS(cfg AliyunKMSConfig) (Resolver, error) {
	if cfg.Name == "" {
		cfg.Name = "aliyun_kms"
	}
	if !ValidScheme(cfg.Name) {
		return nil, fmt.Errorf("aliyun_kms: invalid name %q", cfg.Name)
	}
	if cfg.AccessKeyID == "" || cfg.AccessKeySecret == "" {
		return nil, errors.New("aliyun_kms: access_key_id and access_key_secret are required")
	}
	ep := cfg.Endpoint
	if ep == "" {
		if cfg.Region == "" {
			return nil, errors.New("aliyun_kms: region or endpoint is required")
		}
		ep = "https://kms." + cfg.Region + ".aliyuncs.com"
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("aliyun_kms: endpoint must be an http(s) URL")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConnsPerHost = 2
		client = &http.Client{Timeout: cfg.Timeout, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	a := &aliyunKMS{cfg: cfg, endpoint: u, client: client, now: time.Now, nonce: randomNonce}
	a.cached = newCached(cfg.Name, cfg.CacheTTL, cfg.Logger, a.read)
	return a, nil
}

func (a *aliyunKMS) Close() {
	a.cached.Close()
	a.client.CloseIdleConnections()
}

func randomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// acsPercentEncode is RFC 3986 percent-encoding as the V3 signature requires it: unreserved
// characters A-Z a-z 0-9 - _ . ~ stay; space is %20, '*' is %2A.
func acsPercentEncode(s string) string {
	const hexUp = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUp[c>>4])
		b.WriteByte(hexUp[c&15])
	}
	return b.String()
}

// acsCanonicalQuery sorts the parameters by name and joins the encoded pairs.
func acsCanonicalQuery(params map[string]string) string {
	names := make([]string, 0, len(params))
	for k := range params {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for i, k := range names {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(acsPercentEncode(k))
		b.WriteByte('=')
		b.WriteString(acsPercentEncode(params[k]))
	}
	return b.String()
}

// acsSignV3 signs an RPC-style request per "V3 request structure and signature": it sets the
// x-acs-* headers and Authorization on req. The request URL must already carry canonicalQuery as
// its raw query; body is the request payload (nil for none).
func acsSignV3(req *http.Request, canonicalQuery string, body []byte, action, version, akID, akSecret, stsToken, nonce string, now time.Time) {
	payloadHash := emptySHA256
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	h := map[string]string{
		"host":                  host,
		"x-acs-action":          action,
		"x-acs-version":         version,
		"x-acs-date":            now.UTC().Format("2006-01-02T15:04:05Z"),
		"x-acs-signature-nonce": nonce,
		"x-acs-content-sha256":  payloadHash,
	}
	if stsToken != "" {
		h["x-acs-security-token"] = stsToken
	}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		h["content-type"] = ct
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + strings.TrimSpace(h[k]) + "\n")
		if k != "host" && k != "content-type" {
			req.Header.Set(k, h[k])
		}
	}
	signedHeaders := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonReq := req.Method + "\n" + path + "\n" + canonicalQuery + "\n" + canonHeaders.String() + "\n" + signedHeaders + "\n" + payloadHash
	crSum := sha256.Sum256([]byte(canonReq))
	stringToSign := aliyunAlgorithm + "\n" + hex.EncodeToString(crSum[:])
	mac := hmac.New(sha256.New, []byte(akSecret))
	mac.Write([]byte(stringToSign))
	req.Header.Set("Authorization", aliyunAlgorithm+" Credential="+akID+",SignedHeaders="+signedHeaders+
		",Signature="+hex.EncodeToString(mac.Sum(nil)))
}

func (a *aliyunKMS) read(ctx context.Context, name string) (map[string]string, time.Duration, error) {
	query := acsCanonicalQuery(map[string]string{"SecretName": name})
	u := *a.endpoint
	u.Path, u.RawPath, u.RawQuery = "/", "", query
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return nil, 0, errors.New("aliyun_kms: invalid request")
	}
	req.Header.Set("Accept", "application/json")
	acsSignV3(req, query, nil, "GetSecretValue", aliyunKMSVersion, a.cfg.AccessKeyID, a.cfg.AccessKeySecret,
		a.cfg.SecurityToken, a.nonce(), a.now())
	resp, err := a.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, 0, fmt.Errorf("aliyun_kms: request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxBody+1))
	if err != nil || len(raw) > vaultMaxBody {
		return nil, 0, errors.New("aliyun_kms: unreadable or oversized response")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Code      string `json:"Code"`
			Message   string `json:"Message"`
			RequestID string `json:"RequestId"`
		}
		_ = json.Unmarshal(raw, &e)
		if len(e.Message) > 200 {
			e.Message = e.Message[:200] + "…"
		}
		base := fmt.Errorf("aliyun_kms: HTTP %d %s: %s (request id %s)", resp.StatusCode, e.Code, e.Message, e.RequestID)
		if resp.StatusCode == http.StatusNotFound || strings.Contains(e.Code, "ResourceNotFound") {
			return nil, 0, fmt.Errorf("%w: %v", ErrNotFound, base)
		}
		return nil, 0, base
	}
	var out struct {
		SecretData     string `json:"SecretData"`
		SecretDataType string `json:"SecretDataType"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, 0, errors.New("aliyun_kms: malformed JSON response")
	}
	if out.SecretData == "" {
		return nil, 0, errors.New("aliyun_kms: response carries no SecretData")
	}
	fields := map[string]string{RawField: out.SecretData}
	if t := strings.TrimSpace(out.SecretData); strings.HasPrefix(t, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(t), &obj) == nil {
			for k, val := range obj {
				if k == RawField {
					continue
				}
				switch tv := val.(type) {
				case string:
					fields[k] = tv
				case nil:
				default:
					if b, merr := json.Marshal(tv); merr == nil {
						fields[k] = string(b)
					}
				}
			}
		}
	}
	return fields, 0, nil
}
