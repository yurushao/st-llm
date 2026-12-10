package secretmgr

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// VaultConfig configures a HashiCorp Vault KV version 2 resolver.
//
// Reference paths are LOGICAL paths, the way `vault kv get` takes them, not HTTP API paths:
//
//	vault/secret/stllm/openai#api_key  →  GET {Address}/v1/secret/data/stllm/openai, field "api_key"
//
// The first path segment is the KV v2 mount and the rest is the secret path; the "data/" segment
// of the HTTP API is inserted by the resolver and must not be written in the reference. When
// Mount is set (needed for mounts whose name contains a slash, e.g. "teams/kv"), the whole
// reference path is the secret path inside that mount.
type VaultConfig struct {
	Name      string // scheme, default "vault"
	Address   string // e.g. https://vault.internal:8200
	Namespace string // X-Vault-Namespace (Vault Enterprise / HCP)

	Auth      string // "token" (default) | "approle"
	Token     string // token auth
	TokenFile string // token auth: file holding the token (re-read on every login, e.g. Vault Agent sink)
	RoleID    string // approle
	SecretID  string // approle
	// AppRoleMount is the mount path of the AppRole auth method, default "approle".
	AppRoleMount string

	Mount string // optional fixed KV v2 mount, see above

	CAFile        string // PEM bundle used INSTEAD of the system roots
	SkipTLSVerify bool
	Timeout       time.Duration // per HTTP request, default 5s
	CacheTTL      time.Duration // default 5m

	Logger *slog.Logger
	// HTTPClient overrides the client (tests). CAFile / SkipTLSVerify / Timeout are then ignored.
	HTTPClient *http.Client
}

const vaultMaxBody = 1 << 20

type vault struct {
	*cached
	cfg    VaultConfig
	base   string
	client *http.Client

	mu        sync.Mutex
	token     string
	issued    time.Time
	ttl       time.Duration // 0 = does not expire / unknown
	renewable bool
	looked    bool // token auth: lookup-self done

	stopOnce sync.Once
	stop     chan struct{}
	loopOn   bool
	loopDone chan struct{}
}

// NewVault validates cfg and returns the resolver. It does not contact Vault.
func NewVault(cfg VaultConfig) (Resolver, error) {
	if cfg.Name == "" {
		cfg.Name = "vault"
	}
	if !ValidScheme(cfg.Name) {
		return nil, fmt.Errorf("vault: invalid name %q", cfg.Name)
	}
	u, err := url.Parse(cfg.Address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("vault: address must be an http(s) URL")
	}
	switch cfg.Auth {
	case "", "token":
		cfg.Auth = "token"
		if cfg.Token == "" && cfg.TokenFile == "" {
			return nil, errors.New("vault: token auth needs token or token_file")
		}
	case "approle":
		if cfg.RoleID == "" || cfg.SecretID == "" {
			return nil, errors.New("vault: approle auth needs role_id and secret_id")
		}
	default:
		return nil, fmt.Errorf("vault: unsupported auth %q (token, approle)", cfg.Auth)
	}
	if cfg.AppRoleMount == "" {
		cfg.AppRoleMount = "approle"
	}
	cfg.AppRoleMount = strings.Trim(cfg.AppRoleMount, "/")
	cfg.Mount = strings.Trim(cfg.Mount, "/")
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConnsPerHost = 2
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.SkipTLSVerify} //nolint:gosec // explicit operator opt-in
		if cfg.CAFile != "" {
			pem, rerr := os.ReadFile(cfg.CAFile)
			if rerr != nil {
				return nil, fmt.Errorf("vault: reading ca_file: %w", rerr)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("vault: ca_file holds no PEM certificate")
			}
			tlsCfg.RootCAs = pool
		}
		tr.TLSClientConfig = tlsCfg
		// Never follow redirects: a redirect would carry the Vault token to another host.
		client = &http.Client{Timeout: cfg.Timeout, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	v := &vault{cfg: cfg, base: strings.TrimRight(cfg.Address, "/"), client: client,
		stop: make(chan struct{}), loopDone: make(chan struct{})}
	v.cached = newCached(cfg.Name, cfg.CacheTTL, cfg.Logger, v.read)
	return v, nil
}

func (v *vault) Close() {
	v.stopOnce.Do(func() { close(v.stop) })
	v.mu.Lock()
	on := v.loopOn
	v.mu.Unlock()
	if on {
		<-v.loopDone
	}
	v.cached.Close()
	v.client.CloseIdleConnections()
}

// vaultError is a non-2xx Vault answer. Vault error strings describe the failure, they do not echo
// tokens or secret data; they are still truncated.
type vaultError struct {
	Status int
	Msgs   []string
}

func (e *vaultError) Error() string {
	msg := strings.Join(strings.Fields(strings.Join(e.Msgs, "; ")), " ") // Vault pads multi-errors with newlines and tabs
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	if msg == "" {
		return "vault: HTTP " + strconv.Itoa(e.Status)
	}
	return "vault: HTTP " + strconv.Itoa(e.Status) + ": " + msg
}

// do performs one API call. token "" sends no token (login).
func (v *vault) do(ctx context.Context, method, path, token string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.base+"/v1/"+path, rd)
	if err != nil {
		return errors.New("vault: invalid request path")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if v.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.cfg.Namespace)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		// url.Error carries the URL (address + path, no credentials); keep only the cause to be safe.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("vault: request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxBody+1))
	if err != nil {
		return fmt.Errorf("vault: reading response: %w", err)
	}
	if len(raw) > vaultMaxBody {
		return errors.New("vault: response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ve := &vaultError{Status: resp.StatusCode}
		var e struct {
			Errors []string `json:"errors"`
		}
		if json.Unmarshal(raw, &e) == nil {
			ve.Msgs = e.Errors
		}
		return ve
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("vault: malformed JSON response")
	}
	return nil
}

type vaultAuth struct {
	ClientToken   string `json:"client_token"`
	LeaseDuration int64  `json:"lease_duration"`
	Renewable     bool   `json:"renewable"`
}

// login obtains a token (AppRole) or loads the static one, replacing the current token state.
// Callers hold v.mu.
func (v *vault) loginLocked(ctx context.Context) error {
	now := time.Now()
	if v.cfg.Auth == "approle" {
		var out struct {
			Auth *vaultAuth `json:"auth"`
		}
		err := v.do(ctx, http.MethodPost, "auth/"+v.cfg.AppRoleMount+"/login", "",
			map[string]string{"role_id": v.cfg.RoleID, "secret_id": v.cfg.SecretID}, &out)
		if err != nil {
			return fmt.Errorf("approle login: %w", err)
		}
		if out.Auth == nil || out.Auth.ClientToken == "" {
			return errors.New("vault: approle login returned no token")
		}
		v.token, v.issued = out.Auth.ClientToken, now
		v.ttl, v.renewable = time.Duration(out.Auth.LeaseDuration)*time.Second, out.Auth.Renewable
		v.startLoopLocked()
		return nil
	}
	tok := v.cfg.Token
	if v.cfg.TokenFile != "" {
		b, err := os.ReadFile(v.cfg.TokenFile)
		if err != nil {
			return fmt.Errorf("vault: reading token_file: %w", err)
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		return errors.New("vault: empty token")
	}
	if tok != v.token {
		v.looked = false
	}
	v.token, v.issued, v.ttl, v.renewable = tok, now, 0, false
	if !v.looked {
		// Best effort: learn whether the static token expires so it can be renewed in time.
		var out struct {
			Data struct {
				TTL       int64 `json:"ttl"`
				Renewable bool  `json:"renewable"`
			} `json:"data"`
		}
		if err := v.do(ctx, http.MethodGet, "auth/token/lookup-self", tok, nil, &out); err == nil {
			v.looked = true
			v.ttl, v.renewable = time.Duration(out.Data.TTL)*time.Second, out.Data.Renewable
			if v.ttl > 0 && v.renewable {
				v.startLoopLocked()
			}
		}
	}
	return nil
}

// tokenLocked returns a usable token, logging in when there is none or it has expired.
func (v *vault) tokenLocked(ctx context.Context) (string, error) {
	expired := v.ttl > 0 && time.Since(v.issued) >= v.ttl-time.Second
	if v.token == "" || expired {
		if err := v.loginLocked(ctx); err != nil {
			return "", err
		}
	}
	return v.token, nil
}

// renewLocked extends the current token (renew-self); on failure AppRole logs in again.
func (v *vault) renewLocked(ctx context.Context) error {
	if v.token == "" {
		return v.loginLocked(ctx)
	}
	var err error
	if v.renewable {
		var out struct {
			Auth *vaultAuth `json:"auth"`
		}
		if err = v.do(ctx, http.MethodPost, "auth/token/renew-self", v.token, map[string]any{}, &out); err == nil && out.Auth != nil {
			v.issued = time.Now()
			v.ttl, v.renewable = time.Duration(out.Auth.LeaseDuration)*time.Second, out.Auth.Renewable
			return nil
		}
	}
	if v.cfg.Auth == "approle" || v.cfg.TokenFile != "" {
		return v.loginLocked(ctx)
	}
	if err == nil {
		err = errors.New("vault: token is not renewable")
	}
	return err
}

func (v *vault) startLoopLocked() {
	if v.loopOn {
		return
	}
	select {
	case <-v.stop:
		return
	default:
	}
	v.loopOn = true
	go v.tokenLoop()
}

// tokenLoop renews the token after two thirds of its lifetime (re-login when renewal is not
// possible), retrying with a short delay on failure.
func (v *vault) tokenLoop() {
	defer close(v.loopDone)
	for {
		v.mu.Lock()
		wait := time.Hour
		if v.ttl > 0 {
			wait = time.Until(v.issued.Add(v.ttl * 2 / 3))
		}
		v.mu.Unlock()
		if wait < time.Second {
			wait = time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-v.stop:
			t.Stop()
			return
		case <-t.C:
		}
		v.mu.Lock()
		due := v.ttl > 0 && time.Until(v.issued.Add(v.ttl*2/3)) <= 0
		var err error
		if due {
			ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
			err = v.renewLocked(ctx)
			cancel()
			if err != nil {
				// Retry soon, without spinning: pretend the token was issued a little later.
				v.issued = v.issued.Add(5 * time.Second)
			}
		}
		v.mu.Unlock()
		if err != nil {
			v.logger().Warn("vault token renewal failed", "manager", v.cfg.Name, "error", err.Error())
		}
	}
}

// read fetches one KV v2 secret.
func (v *vault) read(ctx context.Context, path string) (map[string]string, time.Duration, error) {
	mount, sub := v.cfg.Mount, path
	if mount == "" {
		var ok bool
		if mount, sub, ok = strings.Cut(path, "/"); !ok || sub == "" {
			return nil, 0, errors.New("vault: reference path must be <mount>/<secret path>")
		}
	}
	apiPath := mount + "/data/" + sub

	var out struct {
		LeaseDuration int64 `json:"lease_duration"`
		Data          *struct {
			Data     map[string]any `json:"data"`
			Metadata map[string]any `json:"metadata"`
		} `json:"data"`
	}
	call := func() error {
		v.mu.Lock()
		tok, err := v.tokenLocked(ctx)
		v.mu.Unlock()
		if err != nil {
			return err
		}
		return v.do(ctx, http.MethodGet, apiPath, tok, nil, &out)
	}
	err := call()
	var ve *vaultError
	if errors.As(err, &ve) && ve.Status == http.StatusForbidden && (v.cfg.Auth == "approle" || v.cfg.TokenFile != "") {
		// The token may have been revoked or expired early: log in again once.
		v.mu.Lock()
		lerr := v.loginLocked(ctx)
		v.mu.Unlock()
		if lerr == nil {
			err = call()
		}
	}
	if err != nil {
		if errors.As(err, &ve) && ve.Status == http.StatusNotFound {
			return nil, 0, fmt.Errorf("%w (is %q a KV v2 mount and does the secret exist?)", ErrNotFound, mount)
		}
		return nil, 0, err
	}
	if out.Data == nil || out.Data.Data == nil {
		// KV v1 answers {"data": {<fields>}} without the nested data/metadata pair; a deleted
		// KV v2 version has data.data == null.
		return nil, 0, fmt.Errorf("%w (no current version; only KV version 2 is supported)", ErrNotFound)
	}
	fields := make(map[string]string, len(out.Data.Data))
	for k, val := range out.Data.Data {
		switch t := val.(type) {
		case string:
			fields[k] = t
		case nil:
		default:
			b, merr := json.Marshal(t)
			if merr == nil {
				fields[k] = string(b)
			}
		}
	}
	return fields, time.Duration(out.LeaseDuration) * time.Second, nil
}
