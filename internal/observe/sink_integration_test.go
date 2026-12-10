package observe

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/sigv4"
)

// Integration tests against real services; skipped unless the environment names one.
//
//	S3 (MinIO):  STLLM_TEST_S3_ENDPOINT=http://127.0.0.1:14200 STLLM_TEST_S3_ACCESS_KEY=... STLLM_TEST_S3_SECRET_KEY=...
//	             [STLLM_TEST_S3_VHOST_DOMAIN=s3.localhost]  (the server's MINIO_DOMAIN: also tests virtual-hosted addressing)
//	ES / OpenSearch: STLLM_TEST_ES_URL=http://127.0.0.1:14210

type s3TestEnv struct {
	endpoint string
	creds    sigv4.Credentials
	region   string
}

func (e *s3TestEnv) do(t *testing.T, method, pathAndQuery string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.endpoint+pathAndQuery, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sigv4.Sign(req, sigv4.EmptyPayloadHash, e.creds, sigv4.Options{Region: e.region, Service: "s3", S3: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *s3TestEnv) list(t *testing.T, bucket, prefix string) []string {
	t.Helper()
	st, body := e.do(t, "GET", "/"+bucket+"?list-type=2&prefix="+url.QueryEscape(prefix))
	if st != 200 {
		t.Fatalf("list: %d %s", st, body)
	}
	var res struct {
		Contents []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, c := range res.Contents {
		keys = append(keys, c.Key)
	}
	return keys
}

func TestIntegrationS3(t *testing.T) {
	ep := os.Getenv("STLLM_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("STLLM_TEST_S3_ENDPOINT not set")
	}
	env := &s3TestEnv{endpoint: strings.TrimRight(ep, "/"), region: "us-east-1",
		creds: sigv4.Credentials{AccessKeyID: os.Getenv("STLLM_TEST_S3_ACCESS_KEY"), SecretAccessKey: os.Getenv("STLLM_TEST_S3_SECRET_KEY")}}
	bucket := fmt.Sprintf("stllm-it-%d", time.Now().UnixNano())
	if st, body := env.do(t, "PUT", "/"+bucket); st != 200 {
		t.Fatalf("create bucket: %d %s", st, body)
	}
	base := config.Callback{Type: "s3", Endpoint: env.endpoint, Bucket: bucket, AccessKey: env.creds.AccessKeyID,
		SecretKey: env.creds.SecretAccessKey, Region: env.region}

	check := func(t *testing.T, prefix, idPrefix string, n int) {
		keys := env.list(t, bucket, prefix+"/")
		if len(keys) != 1 {
			t.Fatalf("objects under %s: %v", prefix, keys)
		}
		now := time.Now().UTC()
		wantDir := fmt.Sprintf("%s/dt=%s/hour=", prefix, now.Format("2006-01-02"))
		if !strings.HasPrefix(keys[0], wantDir) || !strings.HasSuffix(keys[0], ".jsonl.gz") {
			t.Fatalf("key %q does not match partition layout %q", keys[0], wantDir)
		}
		st, body := env.do(t, "GET", "/"+bucket+"/"+escapeS3Key(keys[0]))
		if st != 200 {
			t.Fatalf("get: %d", st)
		}
		lines := strings.Split(strings.TrimSpace(string(gunzipT(t, body))), "\n")
		if len(lines) != n {
			t.Fatalf("%d lines, want %d", len(lines), n)
		}
		for i, ln := range lines {
			var l core.SpendLog
			if err := json.Unmarshal([]byte(ln), &l); err != nil || l.RequestID != fmt.Sprintf("%s-%04d", idPrefix, i) || l.Cost != 0.0125 {
				t.Fatalf("line %d: %v %+v", i, err, l)
			}
		}
		t.Logf("object %s: %d bytes gzip, %d JSONL rows", keys[0], len(body), n)
	}

	t.Run("path-style", func(t *testing.T) {
		c := base
		c.Prefix = "path"
		s, err := newS3Sink(c, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write(context.Background(), extLogs(250, "p")); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		check(t, "path", "p", 250)
	})

	t.Run("through-recorder", func(t *testing.T) {
		c := base
		c.Prefix = "rec"
		sinks, err := NewSinks([]config.Callback{c}, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		r := NewRecorder(newFakeStore(), RecorderOptions{Sinks: sinks, Logger: quietLogger(), SpoolDir: t.TempDir()})
		for _, l := range extLogs(40, "r") {
			l := l
			l.Charges = nil
			r.Record(&l)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := r.Close(ctx); err != nil {
			t.Fatal(err)
		}
		check(t, "rec", "r", 40)
	})

	t.Run("wrong-secret-rejected", func(t *testing.T) {
		c := base
		c.Prefix = "bad"
		c.SecretKey = "definitely-wrong-secret"
		s, _ := newS3Sink(c, quietLogger())
		_ = s.Write(context.Background(), extLogs(1, "x"))
		err := s.Close()
		if err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("want 403 SignatureDoesNotMatch, got %v", err)
		}
		t.Logf("server answer: %v", err)
		if keys := env.list(t, bucket, "bad/"); len(keys) != 0 {
			t.Fatalf("object stored with a bad signature: %v", keys)
		}
	})

	t.Run("virtual-hosted", func(t *testing.T) {
		domain := os.Getenv("STLLM_TEST_S3_VHOST_DOMAIN")
		if domain == "" {
			t.Skip("STLLM_TEST_S3_VHOST_DOMAIN not set")
		}
		u, _ := url.Parse(env.endpoint)
		no := false
		c := base
		c.Prefix = "vhost"
		c.Endpoint = u.Scheme + "://" + domain + ":" + u.Port()
		c.PathStyle = &no
		s, err := newS3Sink(c, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		if want := u.Scheme + "://" + bucket + "." + domain + ":" + u.Port(); s.base != want {
			t.Fatalf("base %s want %s", s.base, want)
		}
		// <bucket>.<domain> has no DNS record here: dial the real endpoint, keep the Host header.
		tr := s.client.Transport.(*http.Transport)
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, u.Host)
		}
		if err := s.Write(context.Background(), extLogs(7, "v")); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		check(t, "vhost", "v", 7)
	})
}

func TestIntegrationElastic(t *testing.T) {
	base := strings.TrimRight(os.Getenv("STLLM_TEST_ES_URL"), "/")
	if base == "" {
		t.Skip("STLLM_TEST_ES_URL not set")
	}
	get := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	_, info := get("GET", "/", "")
	t.Logf("server: %v", info["version"])
	idx := fmt.Sprintf("stllm-it-%d", time.Now().UnixNano())
	s, err := newElasticSink(config.Callback{Type: "opensearch", Endpoint: base, Index: idx + "-%Y.%m.%d"}, "opensearch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	logs := extLogs(120, "it")
	if err := s.Write(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(context.Background(), logs[:50]); err != nil { // a retried batch must not duplicate
		t.Fatal(err)
	}
	name := idx + "-2026.12.10"
	get("POST", "/"+name+"/_refresh", "")
	st, cnt := get("GET", "/"+name+"/_count", "")
	if st != 200 || cnt["count"].(float64) != 120 {
		t.Fatalf("count: %d %v", st, cnt)
	}
	st, doc := get("GET", "/"+name+"/_doc/it-0007", "")
	src, _ := doc["_source"].(map[string]any)
	if st != 200 || src["request_id"] != "it-0007" || src["@timestamp"] != "2026-12-10T07:30:00.123Z" || src["cost"].(float64) != 0.0125 || src["model_group"] != "gpt-x" {
		t.Fatalf("doc: %d %v", st, doc)
	}
	_, res := get("POST", "/"+name+"/_search", `{"size":0,"query":{"term":{"model_group.keyword":"gpt-x"}},"aggs":{"c":{"sum":{"field":"cost"}}}}`)
	t.Logf("search: hits=%v aggs=%v", res["hits"].(map[string]any)["total"], res["aggregations"])
	_, mp := get("GET", "/"+name+"/_mapping", "")
	props := mp[name].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
	if props["@timestamp"].(map[string]any)["type"] != "date" || props["start_time"].(map[string]any)["type"] != "date" {
		t.Fatalf("timestamps not mapped as date: %v %v", props["@timestamp"], props["start_time"])
	}

	// partial failure: one document conflicts with the existing mapping (http_status is numeric); the server
	// rejects it with 400 and the sink reports it without failing the other documents.
	mixed := extLogs(3, "mix")
	// force a real mapping error: an object where a number is mapped
	s2 := &elasticSink{name: "opensearch", url: s.url, index: name, chunk: 10, client: s.client, backoff: time.Millisecond}
	items := []esItem{}
	for i := range mixed {
		it, _ := s2.item(&mixed[i])
		items = append(items, it)
	}
	items[1].data = []byte(`{"index":{"_index":"` + name + `","_id":"mix-bad"}}` + "\n" + `{"http_status":{"nested":"object"}}` + "\n")
	rejected, reason, err := s2.bulk(context.Background(), items)
	if err != nil || rejected != 1 || reason == "" {
		t.Fatalf("rejected=%d reason=%q err=%v", rejected, reason, err)
	}
	t.Logf("per-item rejection reported by the server: %s", reason)
	get("POST", "/"+name+"/_refresh", "")
	if _, cnt := get("GET", "/"+name+"/_count", ""); cnt["count"].(float64) != 122 {
		t.Fatalf("count after partial failure: %v", cnt)
	}
	get("DELETE", "/"+name, "")
}
