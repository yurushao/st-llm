package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"stllm/internal/core"
)

func TestResourceEndpointURLs(t *testing.T) {
	cases := []struct {
		dep      core.Deployment
		endpoint string
		want     string
	}{
		{core.Deployment{Format: core.FormatOpenAI, APIBase: "https://api.openai.com/v1"}, core.EndpointResponses, "https://api.openai.com/v1/responses"},
		{core.Deployment{Format: core.FormatOpenAI, APIBase: "https://ark.cn-beijing.volces.com/api/v3/"}, core.EndpointFiles, "https://ark.cn-beijing.volces.com/api/v3/files"},
		{core.Deployment{Format: core.FormatOpenAI, APIBase: "https://x/v1?k=v"}, core.EndpointBatches, "https://x/v1/batches?k=v"},
		// Azure: resource-level v1 API, no deployment segment and no api-version, whatever shape api_base has
		{core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com", APIVersion: "2024-10-21"}, core.EndpointResponses, "https://r.openai.azure.com/openai/v1/responses"},
		{core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com/openai", APIVersion: "2024-10-21"}, core.EndpointFiles, "https://r.openai.azure.com/openai/v1/files"},
		{core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com/openai/deployments/d1", APIVersion: "2024-10-21"}, core.EndpointBatches, "https://r.openai.azure.com/openai/v1/batches"},
		{core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com/openai/v1"}, core.EndpointResponses, "https://r.openai.azure.com/openai/v1/responses"},
		// chat keeps the deployment path and api-version
		{core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com", APIVersion: "2024-10-21"}, core.EndpointChat, "https://r.openai.azure.com/openai/deployments/m/chat/completions?api-version=2024-10-21"},
	}
	for _, tc := range cases {
		got, err := URL(&tc.dep, tc.endpoint, "m")
		if err != nil || got != tc.want {
			t.Errorf("URL(%s, %s) = %q, %v; want %q", tc.dep.APIBase, tc.endpoint, got, err, tc.want)
		}
	}
	for _, ep := range []string{core.EndpointResponses, core.EndpointFiles, core.EndpointBatches} {
		if _, err := URL(&core.Deployment{Format: core.FormatAnthropic, APIBase: "https://api.anthropic.com"}, ep, "m"); err == nil {
			t.Errorf("anthropic deployments must not serve %s", ep)
		}
	}
	dep := &core.Deployment{Provider: "p"}
	if got, err := extendURL(dep, "https://x/v1/files?k=v", "/file-1/content", "a=b"); err != nil || got != "https://x/v1/files/file-1/content?k=v&a=b" {
		t.Errorf("extendURL = %q, %v", got, err)
	}
	for _, bad := range []string{"file-1", "/a/../b", "/a?x=1", "/a#frag"} {
		if _, err := extendURL(dep, "https://x/v1/files", bad, ""); err == nil {
			t.Errorf("extendURL accepted path %q", bad)
		}
	}
}

func TestResourceCalls(t *testing.T) {
	type seen struct {
		method, path, query, ct, te, body string
		cl                                int64
	}
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"), strings.Join(r.TransferEncoding, ","), string(b), r.ContentLength}
		if strings.HasSuffix(r.URL.Path, "/content") {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(strings.Repeat("z", 1<<20)))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := New(Options{MaxResponseBytes: 1024})
	dep := &core.Deployment{Provider: "custom", Format: core.FormatOpenAI, APIBase: srv.URL + "/v1", APIKey: "k"}
	ctx := context.Background()

	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointBatches, Method: http.MethodGet, Path: "/batch_1", Query: "limit=2"}); err != nil {
		t.Fatal(err)
	}
	if got.method != "GET" || got.path != "/v1/batches/batch_1" || got.query != "limit=2" || got.ct != "" || got.body != "" {
		t.Errorf("GET resource: %+v", got)
	}
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointResponses, Method: http.MethodDelete, Path: "/resp_1"}); err != nil || got.method != "DELETE" || got.path != "/v1/responses/resp_1" {
		t.Errorf("DELETE resource: %+v %v", got, err)
	}
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointBatches, Path: "/batch_1/cancel"}); err != nil || got.method != "POST" || got.ct != "application/json" {
		t.Errorf("POST without body: %+v %v", got, err)
	}
	// streamed body of unknown length is sent chunked; a declared length is sent as Content-Length
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointFiles, BodyReader: io.LimitReader(strings.NewReader("abcdef"), 6), ContentType: "multipart/form-data; boundary=x"}); err != nil {
		t.Fatal(err)
	}
	if got.body != "abcdef" || got.te != "chunked" || got.cl != -1 || got.ct != "multipart/form-data; boundary=x" {
		t.Errorf("streamed upload: %+v", got)
	}
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointFiles, BodyReader: strings.NewReader("abcdef"), ContentLength: 6}); err != nil || got.cl != 6 || got.te != "" {
		t.Errorf("sized upload: %+v %v", got, err)
	}
	// RawBody is not subject to the buffered-response cap and must be closed by the caller
	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointFiles, Method: http.MethodGet, Path: "/file-1/content", RawBody: true})
	if err != nil || resp.Raw == nil || resp.Body != nil {
		t.Fatalf("raw body: %+v %v", resp, err)
	}
	n, _ := io.Copy(io.Discard, resp.Raw)
	if err := resp.Raw.Close(); err != nil || n != 1<<20 {
		t.Errorf("raw body: %d bytes, close %v", n, err)
	}
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointFiles, Method: http.MethodGet, Path: "/file-1/content"}); err == nil {
		t.Error("buffered download above the cap must fail")
	}
	if _, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointFiles, Method: http.MethodGet, Path: "/../chat/completions"}); err == nil {
		t.Error("path traversal accepted")
	}
}
