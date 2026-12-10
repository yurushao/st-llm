package provider

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"stllm/internal/core"
)

// Google OAuth 2.0 access tokens for Vertex AI.
//
// Service accounts use the JWT-bearer flow documented in
// https://developers.google.com/identity/protocols/oauth2/service-account#httprest : an RS256-signed JWT
// {iss: client_email, scope, aud: token_uri, iat, exp (at most one hour)} is exchanged at the token endpoint
// (grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer) for a bearer token. Deployments from the
// configuration file may instead use the identity of the gateway process: the key file named by
// GOOGLE_APPLICATION_CREDENTIALS, else the GCE / GKE metadata server
// (https://cloud.google.com/compute/docs/access/authenticate-workloads).
//
// Tokens are cached per credential, refreshed in the background once they are within gcpRefreshEarly of
// expiring and fetched at most once at a time per credential (concurrent callers share one fetch).

const (
	gcpScope          = "https://www.googleapis.com/auth/cloud-platform"
	gcpDefaultToken   = "https://oauth2.googleapis.com/token"
	gcpMetadataPath   = "/computeMetadata/v1/instance/service-accounts/default/token"
	gcpRefreshEarly   = 5 * time.Minute  // refresh in the background from here on
	gcpExpirySlack    = 30 * time.Second // never hand out a token this close to expiry
	gcpFetchTimeout   = 15 * time.Second
	gcpErrorBackoff   = 2 * time.Second // after a failed fetch, fail fast for this long instead of hammering the endpoint
	gcpMaxTokenBody   = 64 << 10
	gcpAssertionValid = time.Hour
)

type gcpServiceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// ValidateServiceAccount checks that a credential document is a usable service-account key. The error never
// echoes key material.
func ValidateServiceAccount(doc string) error {
	_, _, err := parseServiceAccount(doc)
	return err
}

func parseServiceAccount(doc string) (*gcpServiceAccount, *rsa.PrivateKey, error) {
	var sa gcpServiceAccount
	if err := json.Unmarshal([]byte(doc), &sa); err != nil {
		return nil, nil, errors.New("服务账号密钥不是合法的 JSON")
	}
	if sa.Type != "" && sa.Type != "service_account" {
		return nil, nil, errors.New("仅支持 type 为 service_account 的 Google 凭据 (不支持 " + truncateUTF8(sa.Type, 40) + ")")
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, nil, errors.New("服务账号密钥缺少 client_email 或 private_key")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = gcpDefaultToken
	}
	if u, err := url.Parse(sa.TokenURI); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, nil, errors.New("服务账号密钥的 token_uri 无效")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, nil, errors.New("服务账号密钥的 private_key 不是 PEM 格式")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, errors.New("服务账号密钥的 private_key 不是 RSA 密钥")
		}
		key = rk
	} else if rk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = rk
	} else {
		return nil, nil, errors.New("服务账号密钥的 private_key 无法解析")
	}
	return &sa, key, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// gcpAssertion builds the signed JWT of the JWT-bearer grant.
func gcpAssertion(sa *gcpServiceAccount, key *rsa.PrivateKey, now time.Time) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if sa.PrivateKeyID != "" {
		header["kid"] = sa.PrivateKeyID
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(map[string]any{
		"iss": sa.ClientEmail, "scope": gcpScope, "aud": sa.TokenURI,
		"iat": now.Unix(), "exp": now.Add(gcpAssertionValid).Unix(),
	})
	signing := b64url(hb) + "." + b64url(cb)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64url(sig), nil
}

// gcpTokenEntry is the cached token of one credential.
type gcpTokenEntry struct {
	mu       sync.Mutex
	token    string
	expiry   time.Time
	inflight chan struct{} // closed when the running fetch ends; nil when none runs
	err      *core.Error   // result of the last failed fetch
	errUntil time.Time
}

type gcpTokens struct {
	entries sync.Map // credential digest -> *gcpTokenEntry
	now     func() time.Time
}

func (t *gcpTokens) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// vertexToken returns a bearer token for a Vertex AI deployment.
func (c *Client) vertexToken(ctx context.Context, dep *core.Deployment) (string, *core.Error) {
	cloud := dep.Cloud
	if cloud == nil {
		return "", gcpAuthError(dep.Provider, "部署缺少 Vertex AI 配置", nil)
	}
	doc := cloud.VertexCredentials
	source := "sa"
	if doc == "" {
		if !cloud.Ambient {
			return "", gcpAuthError(dep.Provider, "部署未配置 vertex_credentials (通过管理接口添加的模型必须自带服务账号密钥)", nil)
		}
		if path := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				return "", gcpAuthError(dep.Provider, "无法读取 GOOGLE_APPLICATION_CREDENTIALS 指向的密钥文件", err)
			}
			doc = string(raw)
		} else {
			source = "metadata"
		}
	}
	sum := sha256.Sum256([]byte(source + "\x00" + doc))
	key := hex.EncodeToString(sum[:])
	v, _ := c.gcp.entries.LoadOrStore(key, &gcpTokenEntry{})
	e := v.(*gcpTokenEntry)

	fetch := func(fctx context.Context) (string, time.Time, *core.Error) {
		if source == "metadata" {
			return c.fetchMetadataToken(fctx, dep)
		}
		return c.fetchServiceAccountToken(fctx, dep, doc)
	}
	for {
		now := c.gcp.clock()
		e.mu.Lock()
		left := e.expiry.Sub(now)
		if e.token != "" && left > gcpExpirySlack {
			tok := e.token
			if left < gcpRefreshEarly && e.inflight == nil && now.After(e.errUntil) {
				c.startTokenFetch(e, fetch) // refresh ahead of expiry without making this request wait
			}
			e.mu.Unlock()
			return tok, nil
		}
		if e.inflight == nil {
			if e.err != nil && now.Before(e.errUntil) {
				err := e.err
				e.mu.Unlock()
				return "", err
			}
			c.startTokenFetch(e, fetch)
		}
		wait := e.inflight
		e.mu.Unlock()
		select {
		case <-wait:
			e.mu.Lock()
			tok, err := e.token, e.err
			valid := tok != "" && e.expiry.Sub(c.gcp.clock()) > gcpExpirySlack
			e.mu.Unlock()
			if valid {
				return tok, nil
			}
			if err != nil {
				return "", err
			}
			// The fetched token is already unusable (expires_in below the slack): do not loop forever.
			return "", gcpAuthError(dep.Provider, "获取到的 Google 访问令牌有效期过短", nil)
		case <-ctx.Done():
			return "", ctxError(dep.Provider, ctx.Err())
		}
	}
}

// startTokenFetch runs one fetch for the entry in the background (e.mu must be held). The fetch is detached
// from any single request so that a caller going away does not fail the others waiting for the same token.
func (c *Client) startTokenFetch(e *gcpTokenEntry, fetch func(context.Context) (string, time.Time, *core.Error)) {
	done := make(chan struct{})
	e.inflight = done
	go func() {
		fctx, cancel := context.WithTimeout(context.Background(), gcpFetchTimeout)
		tok, exp, err := fetch(fctx)
		cancel()
		e.mu.Lock()
		if err != nil {
			e.err, e.errUntil = err, c.gcp.clock().Add(gcpErrorBackoff)
		} else {
			e.token, e.expiry, e.err = tok, exp, nil
		}
		e.inflight = nil
		e.mu.Unlock()
		close(done)
	}()
}

// InvalidateVertexToken drops the cached token of a deployment's credential (used after a 401 from Vertex AI:
// the token may have been revoked before its expiry).
func (c *Client) invalidateVertexToken(token string) {
	c.gcp.entries.Range(func(_, v any) bool {
		e := v.(*gcpTokenEntry)
		e.mu.Lock()
		if e.token == token {
			e.token, e.expiry = "", time.Time{}
		}
		e.mu.Unlock()
		return true
	})
}

func gcpAuthError(provider, msg string, cause error) *core.Error {
	e := core.NewError(http.StatusUnauthorized, core.CodeInvalidAPIKey, prefix(provider)+msg)
	e.Provider, e.Upstream, e.Cause = provider, true, cause
	return e
}

type gcpTokenResponse struct {
	AccessToken string  `json:"access_token"`
	ExpiresIn   float64 `json:"expires_in"`
	Error       string  `json:"error"`
	ErrorDesc   string  `json:"error_description"`
}

func (c *Client) fetchServiceAccountToken(ctx context.Context, dep *core.Deployment, doc string) (string, time.Time, *core.Error) {
	sa, key, err := parseServiceAccount(doc)
	if err != nil {
		return "", time.Time{}, gcpAuthError(dep.Provider, err.Error(), nil)
	}
	now := c.gcp.clock()
	assertion, err := gcpAssertion(sa, key, now)
	if err != nil {
		return "", time.Time{}, gcpAuthError(dep.Provider, "签发 Google 服务账号断言失败", nil)
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sa.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, gcpAuthError(dep.Provider, "服务账号密钥的 token_uri 无效", nil)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.opts.UserAgent)
	// The deployment's transport: same outbound proxy, and for admin-defined models the same SSRF dial guard
	// (token_uri comes from the credential document, i.e. from whoever defined the model).
	tr, terr := c.transport(dep)
	if terr != nil {
		return "", time.Time{}, gcpAuthError(dep.Provider, "出站代理地址无效", terr)
	}
	return c.readToken(ctx, dep, tr, req, now, assertion)
}

// metadataTransport talks to the metadata server directly: never through a proxy.
var metadataTransport = &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second}

func (c *Client) fetchMetadataToken(ctx context.Context, dep *core.Deployment) (string, time.Time, *core.Error) {
	host := os.Getenv("GCE_METADATA_HOST")
	if host == "" {
		host = "metadata.google.internal"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+gcpMetadataPath, nil)
	if err != nil {
		return "", time.Time{}, gcpAuthError(dep.Provider, "GCE_METADATA_HOST 无效", nil)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	return c.readToken(ctx, dep, metadataTransport, req, c.gcp.clock(), "")
}

func (c *Client) readToken(ctx context.Context, dep *core.Deployment, rt http.RoundTripper, req *http.Request, now time.Time, secret string) (string, time.Time, *core.Error) {
	resp, err := rt.RoundTrip(req)
	if err != nil {
		e := classifyTransport(ctx, dep.Provider, secret, false, err, phaseConnect)
		e.Message = prefix(dep.Provider) + "获取 Google 访问令牌失败: " + strings.TrimPrefix(e.Message, prefix(dep.Provider))
		return "", time.Time{}, e
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, gcpMaxTokenBody))
	var tr gcpTokenResponse
	_ = json.Unmarshal(bytes.TrimSpace(body), &tr)
	if resp.StatusCode != http.StatusOK || tr.AccessToken == "" {
		detail := tr.Error
		if tr.ErrorDesc != "" {
			detail += ": " + tr.ErrorDesc
		}
		if detail == "" {
			detail = "HTTP " + http.StatusText(resp.StatusCode)
		}
		msg := "获取 Google 访问令牌失败 (" + truncateUTF8(redact(detail, secret), 300) + ")"
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+msg)
			e.Provider, e.Upstream = dep.Provider, true
			return "", time.Time{}, e
		}
		return "", time.Time{}, gcpAuthError(dep.Provider, msg, nil)
	}
	ttl := time.Duration(tr.ExpiresIn * float64(time.Second))
	if ttl <= 0 || ttl > 12*time.Hour {
		ttl = time.Hour
	}
	return tr.AccessToken, now.Add(ttl), nil
}
