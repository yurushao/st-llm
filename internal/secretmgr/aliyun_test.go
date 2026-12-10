package secretmgr

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

func pemEncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestACSV3DocVector reproduces the fixed-value example of Alibaba Cloud's "V3 request structure
// and signature" page (RunInstances, 2023-10-26T10:22:32Z).
func TestACSV3DocVector(t *testing.T) {
	query := acsCanonicalQuery(map[string]string{
		"ImageId":  "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd",
		"RegionId": "cn-shanghai",
	})
	if query != "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai" {
		t.Fatalf("canonical query = %s", query)
	}
	req, _ := http.NewRequest("POST", "https://ecs.cn-shanghai.aliyuncs.com/?"+query, nil)
	acsSignV3(req, query, nil, "RunInstances", "2014-05-26", "YourAccessKeyId", "YourAccessKeySecret", "",
		"3156853299f313e23d1673dc12e1703d", time.Date(2023, 10, 26, 10, 22, 32, 0, time.UTC))
	want := "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization =\n %s\nwant\n %s", got, want)
	}
}

func TestACSPercentEncode(t *testing.T) {
	if got := acsPercentEncode("a b*c~d/e+f=g&h%"); got != "a%20b%2Ac~d%2Fe%2Bf%3Dg%26h%25" {
		t.Fatal(got)
	}
	if got := acsPercentEncode("凭据"); got != "%E5%87%AD%E6%8D%AE" {
		t.Fatal(got)
	}
}

// verifyACSV3 is an INDEPENDENT server-side verification of the V3 signature, written from the
// specification text (not sharing code with acsSignV3): it rebuilds the canonical request from
// what actually arrived on the wire.
func verifyACSV3(r *http.Request, body []byte, secret string) (akID string, ok bool) {
	auth := r.Header.Get("Authorization")
	const p = "ACS3-HMAC-SHA256 "
	if !strings.HasPrefix(auth, p) {
		return "", false
	}
	parts := map[string]string{}
	for _, kv := range strings.Split(auth[len(p):], ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		parts[k] = v
	}
	// canonical query from the received URL
	vals, _ := url.ParseQuery(r.URL.RawQuery)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var q []string
	enc := func(s string) string {
		e := url.QueryEscape(s)
		e = strings.ReplaceAll(e, "+", "%20")
		e = strings.ReplaceAll(e, "*", "%2A")
		return strings.ReplaceAll(e, "%7E", "~")
	}
	for _, k := range keys {
		q = append(q, enc(k)+"="+enc(vals[k][0]))
	}
	var ch strings.Builder
	for _, h := range strings.Split(parts["SignedHeaders"], ";") {
		v := r.Header.Get(h)
		if h == "host" {
			v = r.Host
		}
		ch.WriteString(h + ":" + strings.TrimSpace(v) + "\n")
	}
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	if r.Header.Get("x-acs-content-sha256") != payload {
		return "", false
	}
	cr := strings.Join([]string{r.Method, r.URL.Path, strings.Join(q, "&"), ch.String(), parts["SignedHeaders"], payload}, "\n")
	crSum := sha256.Sum256([]byte(cr))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("ACS3-HMAC-SHA256\n" + hex.EncodeToString(crSum[:])))
	return parts["Credential"], hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(parts["Signature"]))
}

func TestAliyunKMSGetSecretValue(t *testing.T) {
	secrets := map[string]string{
		"stllm-openai":    `{"api_key":"sk-from-kms","n":7}`,
		"stllm-master":    "plain-master-key-value",
		"name with space": `{"k":"v"}`,
	}
	var sawSTS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ak, ok := verifyACSV3(r, body, "test-secret")
		signed := r.Header.Get("Authorization")
		for _, h := range []string{"host", "x-acs-action", "x-acs-version", "x-acs-date", "x-acs-signature-nonce", "x-acs-content-sha256"} {
			if !strings.Contains(signed, h) {
				ok = false
			}
		}
		if ts, err := time.Parse("2006-01-02T15:04:05Z", r.Header.Get("x-acs-date")); err != nil || time.Since(ts) > 15*time.Minute {
			ok = false
		}
		if !ok || ak != "test-ak" {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"Code": "SignatureDoesNotMatch", "Message": "Specified signature is not matched with our calculation.", "RequestId": "req-1"})
			return
		}
		if r.Header.Get("x-acs-action") != "GetSecretValue" || r.Header.Get("x-acs-version") != "2016-01-20" || r.Method != http.MethodPost {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"Code": "InvalidAction.NotFound"})
			return
		}
		sawSTS = r.Header.Get("x-acs-security-token")
		data, found := secrets[r.URL.Query().Get("SecretName")]
		if !found {
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]string{"Code": "Forbidden.ResourceNotFound", "Message": "Resource not found.", "RequestId": "req-2"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"SecretName": r.URL.Query().Get("SecretName"), "SecretData": data, "SecretDataType": "text",
			"VersionId": "v1", "SecretType": "Generic", "RequestId": "req-3",
			"VersionStages": map[string]any{"VersionStage": []string{"ACSCurrent"}},
		})
	}))
	defer srv.Close()
	ctx := context.Background()

	r, err := NewAliyunKMS(AliyunKMSConfig{Endpoint: srv.URL, AccessKeyID: "test-ak", AccessKeySecret: "test-secret", SecurityToken: "sts-tok"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Scheme() != "aliyun_kms" {
		t.Fatal(r.Scheme())
	}
	if v, err := r.Resolve(ctx, "stllm-openai", "api_key"); err != nil || v != "sk-from-kms" {
		t.Fatalf("json field: %q %v", v, err)
	}
	if sawSTS != "sts-tok" {
		t.Fatal("security token header not sent (and signed)")
	}
	if v, _ := r.Resolve(ctx, "stllm-openai", "n"); v != "7" {
		t.Fatalf("number: %q", v)
	}
	if v, _ := r.Resolve(ctx, "stllm-openai", RawField); v != secrets["stllm-openai"] {
		t.Fatalf("_raw of json: %q", v)
	}
	if v, err := r.Resolve(ctx, "stllm-master", RawField); err != nil || v != "plain-master-key-value" {
		t.Fatalf("_raw: %q %v", v, err)
	}
	if _, err := r.Resolve(ctx, "stllm-master", "api_key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("field of a plain secret: %v", err)
	}
	if _, err := r.Resolve(ctx, "nope", "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret: %v", err)
	}
	// names needing percent-encoding still verify (the fetch layer is called directly: such a
	// name cannot be written in a reference)
	if f, _, err := r.(*aliyunKMS).read(ctx, "name with space"); err != nil || f["k"] != "v" {
		t.Fatalf("encoded name: %v %v", f, err)
	}

	bad, _ := NewAliyunKMS(AliyunKMSConfig{Endpoint: srv.URL, AccessKeyID: "test-ak", AccessKeySecret: "WRONG-SECRET-VALUE"})
	defer bad.Close()
	_, err = bad.Resolve(ctx, "stllm-openai", "api_key")
	if err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") || strings.Contains(err.Error(), "WRONG-SECRET-VALUE") {
		t.Fatalf("bad secret: %v", err)
	}

	if _, err := NewAliyunKMS(AliyunKMSConfig{AccessKeyID: "a", AccessKeySecret: "b"}); err == nil {
		t.Fatal("region or endpoint must be required")
	}
	if _, err := NewAliyunKMS(AliyunKMSConfig{Region: "cn-hangzhou"}); err == nil {
		t.Fatal("credentials must be required")
	}
	def, _ := NewAliyunKMS(AliyunKMSConfig{Region: "cn-hangzhou", AccessKeyID: "a", AccessKeySecret: "b"})
	defer def.Close()
	if got := def.(*aliyunKMS).endpoint.String(); got != "https://kms.cn-hangzhou.aliyuncs.com" {
		t.Fatal(got)
	}
}
