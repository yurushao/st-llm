package mockllm

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// This file fakes what a Vertex AI client talks to:
//
//   - the OAuth 2.0 token endpoint of the service-account flow (POST /token, JWT-bearer grant, RS256 assertion
//     verified strictly; https://developers.google.com/identity/protocols/oauth2/service-account#httprest),
//   - the GCE metadata server token endpoint,
//   - the publisher model endpoints: Gemini (generateContent, streamGenerateContent, countTokens, predict for text
//     embeddings) and Anthropic Claude (rawPredict, streamRawPredict).
//
// The behaviour key of a Vertex call is the key the service account was created with (ServiceAccountJSON); tokens
// from the metadata server behave as "metadata-key". Account key "token-fail" makes the token endpoint answer 500,
// "token-slow" makes it take 300 ms.

const (
	gcpScope       = "https://www.googleapis.com/auth/cloud-platform"
	gcpGrantType   = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	metadataKey    = "metadata-key"
	vertexVersion  = "vertex-2023-10-16"
	bedrockVersion = "bedrock-2023-05-31"
)

type gcpAccount struct {
	email, key, keyID, tokenURL string
}

type gcpToken struct {
	key     string
	expires time.Time
	revoked bool
}

func (c *cloudState) signingKey() *rsa.PrivateKey {
	c.rsaOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic("mockllm: generating the service-account key: " + err.Error())
		}
		c.rsaKey = k
	})
	return c.rsaKey
}

// ServiceAccountJSON returns a Google service-account key file: type, project_id, private_key_id, private_key
// (PKCS#8 PEM; one RSA-2048 key per Server, generated lazily), client_email "<key>@<project>.iam.gserviceaccount.com"
// and token_uri baseURL+"/token". key is the behaviour key (like the API keys of the OpenAI fake: "good-key",
// "fail-500", ...): access tokens minted for this account carry that behaviour.
func (s *Server) ServiceAccountJSON(baseURL, project, key string) string {
	c := s.cloud()
	priv := c.signingKey()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic("mockllm: " + err.Error())
	}
	email := key + "@" + project + ".iam.gserviceaccount.com"
	h := fnv.New64a()
	_, _ = h.Write([]byte(email))
	acct := &gcpAccount{email: email, key: key, keyID: fmt.Sprintf("mockkid%016x", h.Sum64()),
		tokenURL: strings.TrimRight(baseURL, "/") + "/token"}
	c.mu.Lock()
	c.accounts[email] = acct
	c.mu.Unlock()
	b, _ := json.Marshal(map[string]any{
		"type": "service_account", "project_id": project, "private_key_id": acct.keyID,
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": email, "client_id": "100000000000000000001",
		"auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": acct.tokenURL,
		"auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
		"universe_domain":             "googleapis.com",
	})
	return string(b)
}

// TokenRequests returns how many access tokens have been minted (token endpoint and metadata server together),
// to prove caching / singleflight.
func (s *Server) TokenRequests() int {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.minted
}

// SetTokenTTL sets expires_in (seconds) of minted tokens (default 3600) so tests can force a refresh.
func (s *Server) SetTokenTTL(seconds int) {
	c := s.cloud()
	c.mu.Lock()
	c.tokenTTL = seconds
	c.mu.Unlock()
}

// RevokeTokens invalidates every token minted so far (Vertex calls with them then get 401 UNAUTHENTICATED).
func (s *Server) RevokeTokens() {
	c := s.cloud()
	c.mu.Lock()
	for _, t := range c.tokens {
		t.revoked = true
	}
	c.mu.Unlock()
}

func (c *cloudState) mint(key string) (token string, ttl int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.minted++
	c.seq++
	var rnd [9]byte
	_, _ = rand.Read(rnd[:])
	token = "ya29.mock-" + strconv.Itoa(c.seq) + "-" + base64.RawURLEncoding.EncodeToString(rnd[:])
	c.tokens[token] = &gcpToken{key: key, expires: time.Now().Add(time.Duration(c.tokenTTL) * time.Second)}
	return token, c.tokenTTL
}

// bearerKey resolves an access token to its behaviour key; ok is false for unknown, expired or revoked tokens.
func (c *cloudState) bearerKey(r *http.Request) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.tokens[tok]
	if t == nil || t.revoked || !time.Now().Before(t.expires) {
		return "", false
	}
	return t.key, true
}

func oauthErr(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]any{"error": code, "error_description": desc})
}

// tokenEndpoint implements the JWT-bearer grant of the service-account flow.
func (s *Server) tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	c := s.cloud()
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		oauthErr(w, 400, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "malformed form body")
		return
	}
	if gt := r.PostForm.Get("grant_type"); gt != gcpGrantType {
		oauthErr(w, 400, "unsupported_grant_type", "Invalid grant_type: "+gt)
		return
	}
	acct, desc := c.verifyAssertion(r.PostForm.Get("assertion"), time.Now())
	if desc != "" {
		oauthErr(w, 400, "invalid_grant", desc)
		return
	}
	switch acct.key {
	case "token-fail":
		oauthErr(w, 500, "internal_failure", "mock token endpoint failure")
		return
	case "token-slow":
		time.Sleep(300 * time.Millisecond)
	}
	tok, ttl := c.mint(acct.key)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"access_token": tok, "expires_in": ttl, "token_type": "Bearer"})
}

// verifyAssertion checks the signed JWT of a token request; the second result describes the failure ("" = valid).
func (c *cloudState) verifyAssertion(jwt string, now time.Time) (*gcpAccount, string) {
	seg := strings.Split(jwt, ".")
	if len(seg) != 3 {
		return nil, "Invalid JWT: the assertion must have three dot-separated segments."
	}
	dec := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")) }
	hb, err1 := dec(seg[0])
	cb, err2 := dec(seg[1])
	sig, err3 := dec(seg[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, "Invalid JWT: segments are not base64url."
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	var claims struct {
		Iss   string  `json:"iss"`
		Scope string  `json:"scope"`
		Aud   string  `json:"aud"`
		Exp   float64 `json:"exp"`
		Iat   float64 `json:"iat"`
	}
	if json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil, "Invalid JWT: header or claim set is not valid JSON."
	}
	if hdr.Alg != "RS256" || hdr.Typ != "JWT" {
		return nil, "Invalid JWT: header must be {\"alg\":\"RS256\",\"typ\":\"JWT\"}."
	}
	c.mu.Lock()
	acct := c.accounts[claims.Iss]
	c.mu.Unlock()
	if acct == nil {
		return nil, "Invalid grant: account not found"
	}
	if hdr.Kid != "" && hdr.Kid != acct.keyID {
		return nil, "Invalid JWT: unknown key id (kid)."
	}
	digest := sha256.Sum256([]byte(seg[0] + "." + seg[1]))
	if rsa.VerifyPKCS1v15(&c.signingKey().PublicKey, crypto.SHA256, digest[:], sig) != nil {
		return nil, "Invalid JWT Signature."
	}
	if claims.Aud != acct.tokenURL {
		return nil, "Invalid JWT: Failed audience check. The audience must be " + acct.tokenURL
	}
	hasScope := false
	for _, sc := range strings.Fields(claims.Scope) {
		if sc == gcpScope {
			hasScope = true
		}
	}
	if !hasScope {
		return nil, "Invalid OAuth scope or ID token audience provided: scope must contain " + gcpScope
	}
	iat, exp := time.Unix(int64(claims.Iat), 0), time.Unix(int64(claims.Exp), 0)
	if claims.Iat == 0 || claims.Exp == 0 {
		return nil, "Invalid JWT: iat and exp are required."
	}
	if d := now.Sub(iat); d > 5*time.Minute || d < -5*time.Minute {
		return nil, "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe. Check your iat and exp values in the JWT claim."
	}
	if !exp.After(now) || exp.Sub(iat) > time.Hour {
		return nil, "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe. Check your iat and exp values in the JWT claim."
	}
	return acct, ""
}

func (s *Server) metadataToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Metadata-Flavor") != "Google" {
		http.Error(w, "Missing required header \"Metadata-Flavor\": \"Google\"", http.StatusForbidden)
		return
	}
	tok, ttl := s.cloud().mint(metadataKey)
	w.Header().Set("Metadata-Flavor", "Google")
	writeJSON(w, 200, map[string]any{"access_token": tok, "expires_in": ttl, "token_type": "Bearer"})
}

func (s *Server) registerVertex(mux *http.ServeMux) {
	mux.HandleFunc("POST /token", s.tokenEndpoint)
	mux.HandleFunc("GET /computeMetadata/v1/instance/service-accounts/default/token", s.metadataToken)
	for _, v := range []string{"v1", "v1beta1"} {
		mux.HandleFunc("POST /"+v+"/projects/{project}/locations/{location}/publishers/google/models/{modelAction}", s.vertexGoogle)
		mux.HandleFunc("POST /"+v+"/projects/{project}/locations/{location}/publishers/anthropic/models/{modelAction}", s.vertexAnthropic)
	}
}

const vertexUnauthenticated = "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project."

// vertexAuth resolves the behaviour key of a Vertex call from its access token.
func (s *Server) vertexAuth(r *http.Request) (string, bool) {
	if r.Header.Get("X-Goog-Api-Key") != "" {
		return "", false
	}
	return s.cloud().bearerKey(r)
}

func (s *Server) vertexGoogle(w http.ResponseWriter, r *http.Request) {
	model, action := splitModelAction(r.PathValue("modelAction"))
	switch action {
	case "generateContent", "streamGenerateContent", "countTokens", "predict":
	default:
		googleErr(w, 404, "NOT_FOUND", "Publisher Model `"+r.PathValue("modelAction")+"` was not found or your project does not have access to it.")
		return
	}
	key, authed := s.vertexAuth(r)
	body, _, err := readJSONBody(r)
	s.cloudRecord("/vertex/"+action, key, r, body)
	if !authed {
		googleErr(w, 401, "UNAUTHENTICATED", vertexUnauthenticated)
		return
	}
	if err != nil {
		googleBadRequest(w, "Invalid JSON payload received. "+err.Error())
		return
	}
	if action == "predict" {
		if googleFail(w, key) {
			return
		}
		s.vertexPredict(w, key, body)
		return
	}
	s.geminiServe(w, r, true, key, model, action, body)
}

// vertexPredict serves text embeddings (publishers/google/models/<model>:predict).
func (s *Server) vertexPredict(w http.ResponseWriter, key string, body map[string]any) {
	if msg := checkKeys(body, "", "instances", "parameters"); msg != "" {
		googleBadRequest(w, msg)
		return
	}
	instances, ok := body["instances"].([]any)
	if !ok || len(instances) == 0 {
		googleBadRequest(w, "Invalid value at 'instances': at least one instance is required")
		return
	}
	dim := 0
	if pv, present := body["parameters"]; present {
		params, _ := pv.(map[string]any)
		if params == nil {
			googleBadRequest(w, "Invalid value at 'parameters'")
			return
		}
		if msg := checkKeys(params, "parameters", "autoTruncate", "outputDimensionality"); msg != "" {
			googleBadRequest(w, msg)
			return
		}
		if v, has := params["outputDimensionality"]; has {
			n, isN := isInt(v)
			if !isN || n <= 0 {
				googleBadRequest(w, "Invalid value at 'parameters.outputDimensionality' (TYPE_INT32)")
				return
			}
			dim = n
		}
	}
	preds := make([]any, 0, len(instances))
	chars := 0
	for i, ri := range instances {
		inst, _ := ri.(map[string]any)
		at := fmt.Sprintf("instances[%d]", i)
		if inst == nil {
			googleBadRequest(w, "Invalid value at '"+at+"'")
			return
		}
		if msg := checkKeys(inst, at, "content", "task_type", "title"); msg != "" {
			googleBadRequest(w, msg)
			return
		}
		text, isStr := inst["content"].(string)
		if !isStr {
			googleBadRequest(w, "Invalid value at '"+at+".content' (TYPE_STRING): content is required")
			return
		}
		chars += len([]rune(text))
		if key == "embed-short" && i == len(instances)-1 {
			break
		}
		preds = append(preds, map[string]any{"embeddings": map[string]any{"values": embedVector(key, text, dim),
			"statistics": map[string]any{"token_count": countTokens(text), "truncated": false}}})
	}
	writeJSON(w, 200, map[string]any{"predictions": preds, "metadata": map[string]any{"billableCharacterCount": chars}})
}

func anthropicErr(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, map[string]any{"type": "error", "error": map[string]any{"type": typ, "message": msg}})
}

// vertexAnthropic serves Claude on Vertex AI: the Anthropic Messages API with the model in the URL and
// anthropic_version in the body.
func (s *Server) vertexAnthropic(w http.ResponseWriter, r *http.Request) {
	model, action := splitModelAction(r.PathValue("modelAction"))
	if action != "rawPredict" && action != "streamRawPredict" {
		googleErr(w, 404, "NOT_FOUND", "Publisher Model `"+r.PathValue("modelAction")+"` was not found or your project does not have access to it.")
		return
	}
	key, authed := s.vertexAuth(r)
	body, _, err := readJSONBody(r)
	s.cloudRecord("/vertex/"+action, key, r, body)
	if !authed {
		googleErr(w, 401, "UNAUTHENTICATED", vertexUnauthenticated)
		return
	}
	if err != nil {
		anthropicErr(w, 400, "invalid_request_error", "The request body is not valid JSON.")
		return
	}
	if failFor(w, key, true) {
		return
	}
	if v, _ := body["anthropic_version"].(string); v != vertexVersion {
		anthropicErr(w, 400, "invalid_request_error", "anthropic_version: Input should be '"+vertexVersion+"'")
		return
	}
	if _, has := body["model"]; has {
		anthropicErr(w, 400, "invalid_request_error", "model: Extra inputs are not permitted")
		return
	}
	stream, _ := body["stream"].(bool)
	if action == "streamRawPredict" && !stream {
		anthropicErr(w, 400, "invalid_request_error", "stream: streamRawPredict requires \"stream\": true")
		return
	}
	if action == "rawPredict" && stream {
		anthropicErr(w, 400, "invalid_request_error", "stream: rawPredict does not support \"stream\": true, use streamRawPredict")
		return
	}
	if msg := anthropicBodyProblem(body); msg != "" {
		anthropicErr(w, 400, "invalid_request_error", msg)
		return
	}
	// Work on a copy: the recorded body keeps showing what was sent (no model field).
	fwd := make(map[string]any, len(body)+1)
	for k, v := range body {
		fwd[k] = v
	}
	fwd["model"] = model
	s.messages(w, r, key, fwd)
}

// anthropicBodyProblem checks the fields every Anthropic Messages request needs.
func anthropicBodyProblem(body map[string]any) string {
	if n, ok := isInt(body["max_tokens"]); !ok || n <= 0 {
		return "max_tokens: Field required"
	}
	if msgs, ok := body["messages"].([]any); !ok || len(msgs) == 0 {
		return "messages: Field required"
	}
	return ""
}
