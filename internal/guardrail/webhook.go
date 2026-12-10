package guardrail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"stllm/internal/config"
)

const (
	webhookMaxText     = 256 << 10 // bytes of text sent to a webhook
	webhookMaxResponse = 1 << 20   // bytes of response body read
	webhookMaxMessage  = 200       // runes of a webhook-supplied client message
)

// webhook is an external moderation endpoint.
//
// Request:  POST <url>  {"stage":"input|output","text":"..."}   (text capped at 256 KiB, cut at a rune boundary)
// Response: 2xx {"action":"allow|block|mask","text":"<masked text, for mask>","category":"...","message":"..."}
//
// Anything else — transport error, timeout, non-2xx, malformed JSON, unknown action, a mask response
// without text — is a failure, handled according to fail_open.
type webhook struct {
	url      string
	headers  map[string]string
	timeout  time.Duration
	failOpen bool
	client   *http.Client
}

func newWebhook(c *config.GuardrailWebhook, client *http.Client) (*webhook, error) {
	if !validHTTPURL(c.URL) {
		return nil, errors.New("webhook.url 必须是 http 或 https 地址")
	}
	w := &webhook{url: c.URL, timeout: time.Duration(c.Timeout), failOpen: c.FailOpen, client: client}
	if w.timeout <= 0 {
		w.timeout = 3 * time.Second
	}
	if len(c.Headers) > 0 {
		w.headers = make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			w.headers[k] = v
		}
	}
	return w, nil
}

type webhookRequest struct {
	Stage string `json:"stage"`
	Text  string `json:"text"`
}

type webhookResponse struct {
	Action   string  `json:"action"`
	Text     *string `json:"text"`
	Category string  `json:"category"`
	Message  string  `json:"message"`
}

func (w *webhook) call(ctx context.Context, stage, text string) (*webhookResponse, error) {
	body, err := json.Marshal(webhookRequest{Stage: stage, Text: text})
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range w.headers {
		req.Header.Set(k, v)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, webhookMaxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > webhookMaxResponse {
		return nil, errors.New("webhook response too large")
	}
	var out webhookResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("webhook response: %w", err)
	}
	out.Action = strings.ToLower(strings.TrimSpace(out.Action))
	switch out.Action {
	case "allow", "block":
	case "mask":
		if out.Text == nil {
			return nil, errors.New("webhook mask response without text")
		}
	default:
		return nil, fmt.Errorf("webhook response: unknown action %q", out.Action)
	}
	return &out, nil
}

// headCap / tailCap bound a text to webhookMaxText bytes without splitting a rune.
func headCap(text string) string {
	if len(text) <= webhookMaxText {
		return text
	}
	cut := webhookMaxText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

func tailCap(text string) string {
	if len(text) <= webhookMaxText {
		return text
	}
	cut := len(text) - webhookMaxText
	for cut < len(text) && !utf8.RuneStart(text[cut]) {
		cut++
	}
	return text[cut:]
}

// runWebhook evaluates a webhook guardrail over text and folds the outcome into v.
//
// The webhook's answer is authoritative unless the guardrail's action is log (then nothing is
// enforced, hits are only reported): "block" blocks, "mask" replaces the text when canMask is true
// (whole-text checks) and is only reported otherwise (streams). A failure is reported as a
// "webhook_error" hit and blocks unless fail_open is set or the action is log.
func (g *guard) runWebhook(ctx context.Context, stage, text string, v *Verdict, canMask bool) (string, bool) {
	sent := text
	if canMask {
		sent = headCap(text)
	} else {
		sent = tailCap(text)
	}
	res, err := g.hook.call(ctx, stage, sent)
	if err != nil {
		v.addHit(Hit{Guardrail: g.name, Category: catWebhookError})
		if g.hook.failOpen || g.action == actLog {
			return text, false
		}
		subject := "请求"
		if stage == stageOutput {
			subject = "响应"
		}
		v.block(g, stage, catWebhookError, "内容安全服务暂不可用，"+subject+"已被拦截")
		return text, true
	}
	cat := res.Category
	if cat == "" {
		cat = catWebhook
	}
	cat = truncateRunes(strings.ToValidUTF8(cat, "?"), 64)
	switch res.Action {
	case "block":
		v.addHit(Hit{Guardrail: g.name, Category: cat})
		if g.action == actLog {
			return text, false
		}
		v.block(g, stage, cat, truncateRunes(strings.ToValidUTF8(strings.TrimSpace(res.Message), "?"), webhookMaxMessage))
		return text, true
	case "mask":
		v.addHit(Hit{Guardrail: g.name, Category: cat})
		if g.action != actLog && canMask {
			text = *res.Text + text[len(sent):] // anything beyond the cap was not seen and is kept as is
			v.Masked++
		}
	}
	return text, false
}
