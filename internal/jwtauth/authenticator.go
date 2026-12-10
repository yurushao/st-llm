package jwtauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
)

// noModels is an allow-list entry no model name can match: the result of intersecting two allow-lists that
// have nothing in common (an empty list would mean "everything").
const noModels = "\x00none"

const (
	maxTeamsPerToken  = 64
	maxModelsPerToken = 256
	maxClaimValueLen  = 256
)

type ctxKey struct{}

// WithTeamHint records the team the caller asked to act for (request header) for the authenticator.
func WithTeamHint(ctx context.Context, team string) context.Context {
	if team == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, team)
}

func teamHint(ctx context.Context) string {
	s, _ := ctx.Value(ctxKey{}).(string)
	return s
}

// Deps are the gateway services the authenticator builds on.
type Deps struct {
	Auth      *auth.Service
	Store     core.Store // user/team auto-provisioning and its audit trail
	SecretKey string     // general.secret_key: console session tokens are signed with a key derived from it
	Crypto    string     // general.crypto: "standard" (HMAC-SHA256) | "gm" (HMAC-SM3)
	Location  *time.Location
	Logger    *slog.Logger
	Now       func() time.Time
	Client    *http.Client // test hook: overrides the IdP HTTP client
}

// Authenticator turns bearer JWTs (and console session tokens) into gateway identities.
type Authenticator struct {
	cfg   config.JWTAuth
	v     *Verifier
	d     Deps
	cache *tokenCache
	sess  *sessionSigner
	sso   *ssoClient
	prov  singleflight.Group

	providers map[string]*provider // enabled enterprise logins by id (see enterprise.go)
	provOrder []*provider

	teamHeaders []string // canonical names of the headers that may select a team
}

// New builds the authenticator from validated configuration. It performs no network I/O.
func New(cfg config.JWTAuth, d Deps) (*Authenticator, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Location == nil {
		d.Location = time.FixedZone("CST", 8*3600)
	}
	if d.Auth == nil {
		return nil, errors.New("jwtauth: auth service is required")
	}
	a := &Authenticator{cfg: cfg, d: d, teamHeaders: []string{"X-Litellm-Team-Id"}}
	for _, c := range cfg.Issuers {
		if h := http.CanonicalHeaderKey(c.Teams.Header); h != "" && !contains(a.teamHeaders, h) {
			a.teamHeaders = append(a.teamHeaders, h)
		}
	}
	a.v = NewVerifier(cfg.Issuers, VerifierOptions{Now: d.Now, Client: d.Client, Logger: d.Logger})
	if cfg.TokenCacheSize > 0 && cfg.TokenCacheTTL.D() > 0 {
		a.cache = newTokenCache(cfg.TokenCacheSize)
	}
	a.providers = map[string]*provider{}
	if cfg.ProvidersOn() {
		for _, pc := range cfg.SSO.Providers.Enabled() {
			p, err := newProvider(*pc, d)
			if err != nil {
				return nil, err
			}
			a.providers[pc.ID] = p
			a.provOrder = append(a.provOrder, p)
		}
	}
	if cfg.SSO.Enabled || len(a.providers) > 0 {
		signer, err := newSessionSigner(d.Crypto, d.SecretKey, cfg.SSO.SessionEpoch)
		if err != nil {
			return nil, err
		}
		a.sess = signer
	}
	if cfg.SSO.Enabled {
		var is *issuer
		for _, c := range a.v.issuers {
			if c.cfg.Name == cfg.SSO.Issuer || c.cfg.Issuer == cfg.SSO.Issuer {
				is = c
			}
		}
		if is == nil {
			return nil, fmt.Errorf("jwtauth: sso.issuer %q is not a configured issuer", cfg.SSO.Issuer)
		}
		a.sso = &ssoClient{cfg: cfg.SSO, iss: is}
	}
	return a, nil
}

// Close releases background resources.
func (a *Authenticator) Close() {
	a.v.Close()
	for _, p := range a.provOrder {
		if p.ownClient {
			p.client.CloseIdleConnections()
		}
	}
}

// TeamHint extracts the caller's team selection from the request headers ("" when absent). The issuer's
// configured header and LiteLLM's x-litellm-team-id are honoured.
func (a *Authenticator) TeamHint(h http.Header) string {
	for _, name := range a.teamHeaders {
		if v := h[name]; len(v) > 0 && v[0] != "" {
			if len(v[0]) > maxClaimValueLen {
				return v[0][:maxClaimValueLen]
			}
			return v[0]
		}
	}
	return ""
}

// LooksLikeJWT reports whether a bearer token should be handled as a JWT rather than a gateway key: the
// base64url encoding of a JSON object always starts with "eyJ", and compact JOSE objects contain dots.
// Virtual keys ("sk-…") never match.
func LooksLikeJWT(token string) bool {
	return len(token) > 4 && token[0] == 'e' && token[1] == 'y' && token[2] == 'J' && strings.IndexByte(token, '.') > 0
}

// Authenticate is the auth.ExternalAuthenticator of the gateway.
func (a *Authenticator) Authenticate(ctx context.Context, token, _ string) (*auth.Identity, bool, error) {
	switch {
	case strings.HasPrefix(token, sessionPrefix):
		if a.sess == nil {
			return nil, true, core.ErrUnauthorized("会话令牌无效或已过期 (invalid session)")
		}
		id, err := a.authenticateSession(ctx, token)
		return id, true, err
	case LooksLikeJWT(token):
		id, err := a.authenticateJWT(ctx, token)
		return id, true, err
	}
	return nil, false, nil
}

// toCoreError maps verification failures to client-facing errors.
//
// A token that cannot be checked because the identity provider is unreachable and no usable key is cached
// yields 503 with Retry-After, not 401: the gateway fails closed (no access), but tells the client the truth
// — its credential was not found invalid, so it must not discard it — and does not count the request as a
// failed login attempt against the caller's address.
func toCoreError(err error) error {
	var ve *Error
	if !errors.As(err, &ve) {
		return err
	}
	switch ve.Kind {
	case KindUnavailable:
		e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, ve.Msg)
		e.RetryAfter = failBackoff
		e.Cause = ve.Cause
		return e
	case KindForbidden:
		e := core.ErrForbidden(core.CodePermissionDenied, ve.Msg)
		e.Cause = ve.Cause
		return e
	}
	e := core.ErrUnauthorized(ve.Msg)
	e.Cause = ve.Cause
	if ve.Expired {
		e.Code = core.CodeTokenExpired
	}
	return e
}

func expiredError(msg string) *core.Error {
	e := core.ErrUnauthorized(msg)
	e.Code = core.CodeTokenExpired
	return e
}

// Config returns the configuration the authenticator was built from.
func (a *Authenticator) Config() config.JWTAuth { return a.cfg }

func (a *Authenticator) authenticateJWT(ctx context.Context, token string) (*auth.Identity, error) {
	now := a.d.Now()
	var key [sha256.Size]byte
	var ent *cacheEntry
	if a.cache != nil {
		key = sha256.Sum256([]byte(token))
		ent = a.cache.get(key, now)
	}
	if ent == nil {
		vt, err := a.v.Verify(ctx, token)
		if err != nil {
			return nil, toCoreError(err)
		}
		tmpl, err := mapClaims(vt.iss, vt.claims)
		if err != nil {
			return nil, toCoreError(err)
		}
		ent = &cacheEntry{iss: vt.iss, tmpl: tmpl, exp: vt.exp.Add(vt.iss.cfg.Leeway.D())}
		if a.cache != nil {
			until := now.Add(a.cfg.TokenCacheTTL.D())
			if ent.exp.Before(until) {
				until = ent.exp
			}
			ent.until = until
			a.cache.put(key, ent, now)
		}
	} else if !now.Before(ent.exp) {
		return nil, expiredError("令牌已过期 (token expired)")
	}
	return a.identity(ctx, ent.iss, ent.tmpl, teamHint(ctx))
}

// identity resolves a mapped principal against the gateway's teams and users (provisioning them first when
// the issuer is configured to), yielding the Identity every other control operates on.
func (a *Authenticator) identity(ctx context.Context, is *issuer, tmpl *auth.ExternalPrincipal, hint string) (*auth.Identity, error) {
	p := *tmpl // the cached template is shared between requests: copy, never mutate
	p.TeamHint = hint
	if hint != "" && len(p.Teams) == 0 {
		return nil, core.ErrForbidden(core.CodePermissionDenied, "令牌未声明任何团队, 不能通过请求头选择团队 (token carries no team)")
	}
	if is.cfg.Teams.Unknown == "auto_create" {
		for _, tid := range p.Teams {
			if err := a.ensureTeam(ctx, is, tid, &p); err != nil {
				return nil, err
			}
		}
	}
	if is.cfg.Users.AutoCreate && p.UserID != "" {
		if err := a.ensureUser(ctx, is, &p); err != nil {
			return nil, err
		}
	}
	return a.d.Auth.IdentityFor(ctx, p)
}

// mapClaims derives the gateway principal from verified claims according to the issuer's mapping. The
// result is immutable and may be cached.
func mapClaims(is *issuer, c map[string]any) (*auth.ExternalPrincipal, error) {
	cfg := &is.cfg
	rawUser, ok := claimString(c, cfg.Claims.UserID)
	if !ok || rawUser == "" {
		return nil, invalid(fmt.Sprintf("令牌缺少用户标识声明 %s (missing subject)", cfg.Claims.UserID), nil)
	}
	if len(rawUser) > maxClaimValueLen || hasControl(rawUser) {
		return nil, invalid("令牌的用户标识无效 (invalid subject)", nil)
	}
	userID := safeID(cfg.UserIDPrefix, rawUser, "sha256-")
	email, _ := claimString(c, cfg.Claims.Email)
	if len(email) > 254 || hasControl(email) {
		email = ""
	}
	p := &auth.ExternalPrincipal{
		KeyHash: "jwt:" + is.hash8 + ":" + userID,
		UserID:  userID,
		// The label shown as actor in audit logs is built from the verified subject, never from the email
		// claim, which many IdPs let users edit.
		Alias: "sso:" + userID,
		RPM:   cfg.Defaults.RPM, TPM: cfg.Defaults.TPM, MaxParallel: cfg.Defaults.MaxParallel,
		CNOnly: cfg.Defaults.CNOnly, Guardrails: cfg.Defaults.Guardrails,
		ModelMaxBudget:     cfg.Defaults.ModelMaxBudget,
		IgnoreUnknownTeams: cfg.Teams.Unknown == "ignore",
		RequireTeam:        *cfg.Teams.Require,
		RequireUser:        cfg.Users.Require,
		Metadata:           map[string]any{"auth": "jwt", "jwt_issuer": cfg.Name, "jwt_sub": rawUser},
	}
	if email != "" {
		p.Metadata["email"] = email
	}

	// ---- teams ----
	if cfg.Claims.Teams != "" {
		if raw, present := lookupClaim(c, cfg.Claims.Teams); present && raw != nil {
			vals, ok := scalarsOf(raw)
			if !ok {
				return nil, forbidden(fmt.Sprintf("令牌的团队声明 %s 格式无效 (invalid team claim)", cfg.Claims.Teams))
			}
			seen := map[string]bool{}
			for _, g := range vals {
				tid, isTeam := mapTeam(cfg, g)
				if !isTeam || seen[tid] {
					continue
				}
				seen[tid] = true
				if len(p.Teams) >= maxTeamsPerToken {
					return nil, forbidden("令牌声明的团队数量过多 (too many teams)")
				}
				p.Teams = append(p.Teams, tid)
			}
		}
	}

	// ---- role: only ever admin, viewer or user. There is no claim value that yields master. ----
	p.Role = cfg.Roles.Default
	var roleVals []string
	if cfg.Claims.Role != "" {
		if raw, present := lookupClaim(c, cfg.Claims.Role); present {
			roleVals, _ = scalarsOf(raw)
		}
	}
	scopes := scopesOf(c)
	switch {
	case intersects(roleVals, cfg.Roles.Admin) || intersects(scopes, cfg.Roles.AdminScopes):
		p.Role = core.RoleAdmin
	case intersects(roleVals, cfg.Roles.Viewer) || intersects(scopes, cfg.Roles.ViewerScopes):
		p.Role = core.RoleViewer
	}

	// ---- models: the issuer default is a ceiling, a models claim can only narrow it ----
	p.Models = cfg.Defaults.Models
	if cfg.Claims.Models != "" {
		if raw, present := lookupClaim(c, cfg.Claims.Models); present && raw != nil {
			vals, ok := scalarsOf(raw)
			if !ok || len(vals) > maxModelsPerToken {
				return nil, forbidden(fmt.Sprintf("令牌的模型声明 %s 格式无效 (invalid models claim)", cfg.Claims.Models))
			}
			var claimed []string
			for _, m := range vals {
				if m != "" && len(m) <= maxClaimValueLen && !hasControl(m) {
					claimed = append(claimed, m)
				}
			}
			p.Models = intersectModels(cfg.Defaults.Models, claimed)
		}
	}

	if cfg.Claims.EndUser != "" {
		if eu, ok := claimString(c, cfg.Claims.EndUser); ok && len(eu) <= 128 && !hasControl(eu) {
			p.EndUser = eu
		}
	}
	return p, nil
}

// mapTeam translates one value of the team claim into a team id; ok=false when the value does not denote a
// gateway team under the issuer's mapping.
func mapTeam(cfg *config.JWTIssuer, g string) (string, bool) {
	if g == "" || len(g) > maxClaimValueLen {
		return "", false
	}
	if tid, ok := cfg.Teams.Map[g]; ok {
		return tid, true
	}
	switch {
	case cfg.Teams.ClaimPrefix != "":
		rest, ok := strings.CutPrefix(g, cfg.Teams.ClaimPrefix)
		if !ok {
			return "", false
		}
		g = rest
	case len(cfg.Teams.Map) > 0:
		return "", false // a mapping table without a prefix is exhaustive
	}
	tid := cfg.Teams.IDPrefix + g
	if !idRe.MatchString(tid) {
		// Not a possible team id: the management API could never have created it (typical case: Keycloak's
		// "/group" paths without teams.claim_prefix "/"). Under "reject" it stays a candidate so the token is
		// refused with a message naming it; otherwise it is simply not a team.
		if cfg.Teams.Unknown != "reject" {
			return "", false
		}
		if len(tid) > 128 || hasControl(tid) {
			return safeID("", tid, "invalid-team-"), true
		}
	}
	return tid, true
}

// intersectModels returns an allow-list admitting exactly what both lists admit. An empty ceiling means no
// ceiling; an empty claim list admits nothing.
func intersectModels(ceiling, claimed []string) []string {
	if len(claimed) == 0 {
		return []string{noModels}
	}
	if len(ceiling) == 0 {
		return claimed
	}
	var out []string
	add := func(m string) {
		if !contains(out, m) {
			out = append(out, m)
		}
	}
	for _, m := range claimed {
		if auth.ModelAllowed(ceiling, m) {
			add(m)
		}
	}
	for _, m := range ceiling {
		if auth.ModelAllowed(claimed, m) {
			add(m)
		}
	}
	if len(out) == 0 {
		return []string{noModels}
	}
	return out
}

func claimString(c map[string]any, path string) (string, bool) {
	v, ok := lookupClaim(c, path)
	if !ok {
		return "", false
	}
	vals, ok := scalarsOf(v)
	if !ok || len(vals) != 1 {
		return "", false
	}
	if _, isArr := v.([]any); isArr {
		return "", false
	}
	return vals[0], true
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func constEq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ---------- provisioning (opt-in) ----------

func (a *Authenticator) audit(ctx context.Context, is *issuer, action, targetType, targetID string, detail map[string]any) {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", action, targetType, targetID, a.d.Now().UnixNano())))
	entry := &core.AuditLog{
		ID: fmt.Sprintf("aud-%x", sum[:12]), Time: a.d.Now(), Actor: "jwt:" + is.cfg.Name, Action: action,
		TargetType: targetType, TargetID: targetID, Detail: detail, Success: true,
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := a.d.Store.InsertAudit(cctx, entry); err != nil {
		a.d.Logger.Error("jwtauth: 写入审计日志失败", "action", action, "target", targetID, "err", err)
	}
}

func (a *Authenticator) budgetReset(duration string) *time.Time {
	if duration == "" {
		return nil
	}
	next, err := auth.NextReset(a.d.Now(), duration, a.d.Location)
	if err != nil {
		return nil
	}
	return &next
}

func provisionErr(err error) error {
	e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "鉴权服务暂时不可用, 请稍后重试")
	e.Cause = err
	return e
}

func isConflict(err error) bool {
	var ce *core.Error
	return errors.As(err, &ce) && (ce.Status == http.StatusConflict || ce.Code == core.CodeConflict)
}

// ensureUser inserts the user record of a subject seen for the first time.
func (a *Authenticator) ensureUser(ctx context.Context, is *issuer, p *auth.ExternalPrincipal) error {
	if a.d.Store == nil {
		return nil
	}
	_, err := a.d.Auth.LookupUser(ctx, p.UserID)
	if err == nil {
		return nil
	}
	if !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	email, _ := p.Metadata["email"].(string)
	_, err, _ = a.prov.Do("u:"+p.UserID, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		u := &core.UserRecord{
			ID: p.UserID, Alias: firstNonEmpty(email, p.UserID), Email: email, CreatedAt: a.d.Now(),
			MaxBudget: is.cfg.Users.MaxBudget, BudgetDuration: is.cfg.Users.BudgetDuration,
			BudgetResetAt: a.budgetReset(is.cfg.Users.BudgetDuration),
			Metadata:      map[string]any{"source": "jwt_auto_create", "jwt_issuer": is.cfg.Name},
		}
		if cerr := a.d.Store.CreateUser(cctx, u); cerr != nil {
			if isConflict(cerr) { // another replica won the race
				a.d.Auth.Invalidate("user", p.UserID)
				return nil, nil
			}
			return nil, provisionErr(cerr)
		}
		a.d.Auth.Invalidate("user", p.UserID)
		a.audit(ctx, is, "user.new", "user", p.UserID, map[string]any{"source": "jwt_auto_create", "issuer": is.cfg.Issuer, "email": email})
		a.d.Logger.Info("jwtauth: 已为首次登录的用户创建记录", "user", p.UserID, "issuer", is.cfg.Name)
		return nil, nil
	})
	return err
}

// ensureTeam inserts a team named by the token when the issuer opted into team auto-creation.
func (a *Authenticator) ensureTeam(ctx context.Context, is *issuer, tid string, p *auth.ExternalPrincipal) error {
	if a.d.Store == nil || !idRe.MatchString(tid) || strings.HasPrefix(tid, "invalid-team-") {
		return nil
	}
	_, err := a.d.Auth.LookupTeam(ctx, tid)
	if err == nil {
		return nil
	}
	if !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	_, err, _ = a.prov.Do("t:"+tid, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		d := is.cfg.Teams.AutoCreate
		t := &core.TeamRecord{
			ID: tid, Alias: tid, Models: d.Models, MaxBudget: d.MaxBudget, BudgetDuration: d.BudgetDuration,
			BudgetResetAt: a.budgetReset(d.BudgetDuration), RPM: d.RPM, TPM: d.TPM, CNOnly: d.CNOnly, CreatedAt: a.d.Now(),
			Metadata: map[string]any{"source": "jwt_auto_create", "jwt_issuer": is.cfg.Name},
		}
		if cerr := a.d.Store.CreateTeam(cctx, t); cerr != nil {
			if isConflict(cerr) {
				a.d.Auth.Invalidate("team", tid)
				return nil, nil
			}
			return nil, provisionErr(cerr)
		}
		a.d.Auth.Invalidate("team", tid)
		a.audit(ctx, is, "team.new", "team", tid, map[string]any{"source": "jwt_auto_create", "issuer": is.cfg.Issuer, "first_user": p.UserID})
		a.d.Logger.Info("jwtauth: 已根据令牌声明创建团队", "team", tid, "issuer", is.cfg.Name)
		return nil, nil
	})
	return err
}

// ---------- verified-token cache ----------

type cacheEntry struct {
	iss   *issuer
	tmpl  *auth.ExternalPrincipal
	exp   time.Time // token expiry (leeway included)
	until time.Time // end of trust without re-verification
}

// tokenCache remembers recently verified tokens by the SHA-256 of their text, so the hot path costs a hash
// and a map lookup instead of a signature verification. Only fully verified tokens are stored; an entry is
// never served past the token's own expiry nor past token_cache_ttl. Memory is bounded by max entries.
type tokenCache struct {
	mu  sync.RWMutex
	m   map[[sha256.Size]byte]*cacheEntry
	max int
}

func newTokenCache(max int) *tokenCache {
	return &tokenCache{m: make(map[[sha256.Size]byte]*cacheEntry, 256), max: max}
}

func (c *tokenCache) get(k [sha256.Size]byte, now time.Time) *cacheEntry {
	c.mu.RLock()
	e := c.m[k]
	c.mu.RUnlock()
	if e == nil || !now.Before(e.until) {
		return nil
	}
	return e
}

func (c *tokenCache) put(k [sha256.Size]byte, e *cacheEntry, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for key, old := range c.m {
			if !now.Before(old.until) {
				delete(c.m, key)
			}
		}
		// Still full of live entries: drop an arbitrary eighth (map order is random) to make room.
		if len(c.m) >= c.max {
			drop := c.max/8 + 1
			for key := range c.m {
				delete(c.m, key)
				if drop--; drop <= 0 {
					break
				}
			}
		}
	}
	c.m[k] = e
}

func (c *tokenCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m)
}
