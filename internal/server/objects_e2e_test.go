package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/mockllm"
)

// Deployments used by the tests of the object APIs (videos, vector stores, fine-tuning, assistants,
// containers) and of the auxiliary endpoints. obj-a and obj-a-mini share one provider account (same
// endpoint and key); obj-b is another account.
const objModels = `
  - model_name: video-a
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-key }
    model_info: { mode: video_generation, video_cost_per_second: 0.5, video_cost_per_second_by_size: { "1280x720": 0.8, "1080p": 2 }, cost_per_request: 0.1 }
  - model_name: video-usd
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-usd-key }
    model_info: { mode: video_generation, output_cost_per_video_per_second: 0.1 }
  - model_name: video-fail
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-fail }
    model_info: { mode: video_generation, video_cost_per_second: 0.5 }
  - model_name: video-bare
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-bare }
    model_info: { mode: video_generation, video_cost_per_second: 0.2, video_cost_per_second_by_size: { "480p": 0.1 } }
  - model_name: video-global
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-global-key, region: global }
    model_info: { mode: video_generation }
  - model_name: video-lb
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: fail-500, order: 1 }
    model_info: { mode: video_generation }
  - model_name: video-lb
    params: { model: custom/mock-video, api_base: %[1]s/v1, api_key: video-lb-good, order: 2 }
    model_info: { mode: video_generation, video_cost_per_video: 3 }
  - model_name: obj-a
    params: { model: custom/mock-obj, api_base: %[1]s/v1, api_key: obj-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000, cost_per_1k_search_units: 5000, training_cost_per_mtok: 100 }
  - model_name: obj-a-mini
    params: { model: custom/mock-obj-mini, api_base: %[1]s/v1, api_key: obj-key }
    model_info: { input_cost_per_mtok: 10, output_cost_per_mtok: 20 }
  - model_name: obj-b
    params: { model: custom/mock-obj-b, api_base: %[1]s/v1, api_key: obj-key-b }
  - model_name: obj-global
    params: { model: custom/mock-obj, api_base: %[1]s/v1, api_key: obj-global-key, region: global }
  - model_name: obj-nousage
    params: { model: custom/mock-obj, api_base: %[1]s/v1, api_key: no-usage }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: obj-cut
    params: { model: custom/mock-obj, api_base: %[1]s/v1, api_key: cut-stream }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: obj-azure
    params: { model: azure/asst-deploy, api_base: %[1]s, api_key: azure-obj-key }
  - model_name: mod
    params: { model: custom/omni-moderation, api_base: %[1]s/v1, api_key: mod-key }
    model_info: { mode: moderation, input_cost_per_mtok: 100 }
  - model_name: ocr
    params: { model: custom/mock-ocr, api_base: %[1]s/v1, api_key: ocr-key }
    model_info: { mode: ocr, ocr_cost_per_page: 0.01, cost_per_request: 0.002 }
  - model_name: web-search
    params: { model: custom/search, api_base: %[1]s/v1, api_key: search-key }
    model_info: { mode: search, cost_per_1k_search_units: 20 }
  - model_name: img
    params: { model: custom/mock-image, api_base: %[1]s/v1, api_key: img-key }
    model_info: { mode: image, cost_per_image: 0.2 }
  - model_name: whisper
    params: { model: custom/mock-whisper, api_base: %[1]s/v1, api_key: audio-key }
    model_info: { mode: audio }
`

// newObjHarness is newExtHarness plus the deployments above. general holds extra lines for the `general:`
// block (two-space indented), tail is appended as further top-level YAML.
func newObjHarness(t *testing.T, general, tail string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfg := fmt.Sprintf(baseConfig+extModels+objModels, up.URL, dir)
	if general != "" {
		cfg = strings.Replace(cfg, "general:\n", "general:\n"+general, 1)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), cfgPath)
	if err != nil {
		up.Close()
		t.Fatalf("server.New: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	h := &harness{t: t, app: app, gw: gw, mock: mock, up: up}
	t.Cleanup(func() {
		gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
		up.Close()
	})
	return h
}

// formPart is one multipart part: a text field, or a file when filename is set.
type formPart struct{ name, value, filename string }

// form posts a multipart form.
func (h *harness) form(key, path string, parts []formPart, hdr ...string) resp {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.filename != "" {
			fw, _ := mw.CreateFormFile(p.name, p.filename)
			_, _ = io.WriteString(fw, p.value)
			continue
		}
		_ = mw.WriteField(p.name, p.value)
	}
	_ = mw.Close()
	req, _ := http.NewRequest("POST", h.gw.URL+path, &buf)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("form %s: %v", path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, raw}
}

// must performs a request and fails the test unless it answers with the wanted status.
func (h *harness) must(status int, method, path, key string, body any, hdr ...string) map[string]any {
	h.t.Helper()
	r := h.do(method, path, key, body, hdr...)
	if r.Status != status {
		h.t.Fatalf("%s %s: got %d, want %d: %s", method, path, r.Status, status, r.Body)
	}
	m, _ := h.jsonAny(r).(map[string]any)
	return m
}

// uploadFile uploads a file for a model group and returns its id.
func (h *harness) uploadFile(key, model, purpose, content string) string {
	h.t.Helper()
	r := h.upload(key, "/v1/files", []part{{"purpose", purpose}, {"target_model_names", model}, {"file", content}})
	if r.Status != 200 {
		h.t.Fatalf("upload: %d %s", r.Status, r.Body)
	}
	return r.JSON(h.t)["id"].(string)
}

// spendRow waits for the spend row with a request id.
func (h *harness) spendRow(hash, requestID string) map[string]any {
	h.t.Helper()
	var row map[string]any
	eventually(h.t, "spend row "+requestID, func() bool {
		for _, l := range h.spendRows(hash) {
			if l["request_id"] == requestID {
				row = l
				return true
			}
		}
		return false
	})
	return row
}

func (h *harness) countRows(hash, requestID string) int {
	n := 0
	for _, l := range h.spendRows(hash) {
		if l["request_id"] == requestID {
			n++
		}
	}
	return n
}

func (h *harness) keySpend(hash string) float64 {
	info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(h.t)["info"].(map[string]any)
	return info["spend"].(float64)
}

func near(a, b float64) bool { return a-b < 1e-9 && b-a < 1e-9 }

// denied asserts that every request answers "not found" (404, or a 400 naming an unknown object for
// references) and that none of them reached the upstream.
func (h *harness) denied(key string, reqs [][3]any) {
	h.t.Helper()
	before := h.mock.Total()
	for _, rq := range reqs {
		method, path := rq[0].(string), rq[1].(string)
		r := h.do(method, path, key, rq[2])
		if r.Status != 404 && r.Status != 400 {
			h.t.Fatalf("%s %s with a foreign object: got %d, want 404/400: %s", method, path, r.Status, r.Body)
		}
		if !strings.Contains(string(r.Body), "No ") || !strings.Contains(string(r.Body), "found") {
			h.t.Fatalf("%s %s: a foreign id must read like an unknown id: %s", method, path, r.Body)
		}
	}
	if after := h.mock.Total(); after != before {
		h.t.Fatalf("requests with foreign ids reached the upstream (%d calls)", after-before)
	}
}
