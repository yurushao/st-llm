package guardrail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"stllm/internal/config"
)

// Third-party guardrail providers.
//
// A provider is a remoteChecker: it classifies one text and reports whether it violates the provider's
// policy, optionally with a masked rendering. The engine treats providers exactly like webhook
// guardrails:
//
//   - they run in configuration order and receive the text as left by the guardrails before them, so a
//     `pii` guardrail with action mask configured first means the provider only ever sees masked content;
//   - action block blocks on a violation; action mask replaces the text when the provider returned one
//     (only Presidio does; the other providers reject action mask at load time); action log only reports;
//   - any failure (transport, timeout, non-2xx, malformed answer) is a "<provider>_error" hit and blocks
//     unless fail_open is set or the action is log;
//   - on streamed output they are evaluated on the accumulated text every streamHookEvery bytes and at
//     the end, and never mask;
//   - hits carry the provider's category only, never the matched text.
const (
	remoteDefaultTimeout = 3 * time.Second
	remoteMaxResponse    = 1 << 20
	remoteMaxChunks      = 8 // per-call content limits are handled by splitting; at most this many calls per text
)

// remoteResult is a provider's answer for one text.
type remoteResult struct {
	flagged    bool
	categories []string // what was detected (first one names the verdict); provider vocabulary
	masked     *string  // masked rendering of the text that was sent (providers that can mask, when asked)
	truncated  bool     // part of the text was not examined (longer than the provider accepts)
}

// remoteMessenger is implemented by providers whose block message is part of a contract clients match on.
type remoteMessenger interface {
	blockMessage(stage string) string
}

// remoteHolder is implemented by providers that judge complete texts only: a streamed response is then
// held back until the provider answered (Set.HoldsOutput).
type remoteHolder interface {
	holdOutput() bool
}

type remoteChecker interface {
	kind() string // short provider name: hit category prefix ("aliyun" -> "aliyun_error")
	policy() (timeout time.Duration, failOpen bool)
	// check classifies text. wantMask asks for a masked rendering when the provider can produce one.
	// Errors must not contain credentials.
	check(ctx context.Context, stage, text string, wantMask bool) (remoteResult, error)
}

// newRemoteChecker builds the provider for c.Type; (nil, nil) when the type is not a provider type.
func newRemoteChecker(c *config.Guardrail, act action, client *http.Client) (remoteChecker, error) {
	var (
		rc  remoteChecker
		err error
	)
	switch c.Type {
	case "aliyun_text_moderation":
		rc, err = newAliyunModeration(&c.Aliyun, client)
	case "tencent_text_moderation":
		rc, err = newTencentModeration(&c.Tencent, client)
	case "presidio":
		return newPresidio(&c.Presidio, act, client)
	case "openai_moderation":
		rc, err = newOpenAIModeration(&c.OpenAIModeration, client)
	case "bedrock":
		if act == actMask {
			return nil, fmt.Errorf("bedrock 不支持 action: mask: 是否脱敏由 Bedrock 护栏自身的敏感信息策略 (ANONYMIZE) 决定, 可选 block、log")
		}
		return newBedrockGuardrail(&c.Bedrock, client)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if act == actMask {
		return nil, fmt.Errorf("%s 不支持 action: mask（该服务不返回脱敏文本，可选 block、log）", c.Type)
	}
	return rc, nil
}

// remoteBase carries what every provider shares.
type remoteBase struct {
	name     string
	timeout  time.Duration
	failOpen bool
	client   *http.Client
}

func newRemoteBase(name string, timeout config.Duration, failOpen bool, client *http.Client) remoteBase {
	t := timeout.D()
	if t <= 0 {
		t = remoteDefaultTimeout
	}
	return remoteBase{name: name, timeout: t, failOpen: failOpen, client: client}
}

func (b *remoteBase) kind() string                  { return b.name }
func (b *remoteBase) policy() (time.Duration, bool) { return b.timeout, b.failOpen }

// do sends req and returns the (size-capped) body of a 2xx answer. Error texts carry the status code
// only: neither the URL nor the response body, which may echo credentials or the checked content.
func (b *remoteBase) do(req *http.Request) ([]byte, error) {
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, errors.New(b.name + ": " + transportErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("%s: status %d", b.name, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, remoteMaxResponse+1))
	if err != nil {
		return nil, errors.New(b.name + ": " + transportErr(err))
	}
	if len(raw) > remoteMaxResponse {
		return nil, errors.New(b.name + ": response too large")
	}
	return raw, nil
}

// transportErr classifies a transport error without echoing the URL (*url.Error prints it).
func transportErr(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "request failed"
}

// runExternal dispatches to the webhook or provider path.
func (g *guard) runExternal(ctx context.Context, stage, text string, v *Verdict, canMask bool) (string, bool) {
	if g.typ == typWebhook {
		return g.runWebhook(ctx, stage, text, v, canMask)
	}
	return g.runRemote(ctx, stage, text, v, canMask)
}

// runRemote evaluates a provider guardrail over text and folds the outcome into v (see the rules at
// the top of this file). It returns the possibly masked text and whether the request is blocked.
func (g *guard) runRemote(ctx context.Context, stage, text string, v *Verdict, canMask bool) (string, bool) {
	sent := text
	if canMask {
		sent = headCap(text)
	} else {
		sent = tailCap(text)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout, failOpen := g.remote.policy()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	res, err := g.remote.check(cctx, stage, sent, canMask && g.action == actMask)
	cancel()
	kind := g.remote.kind()
	if err != nil {
		v.addHit(Hit{Guardrail: g.name, Category: kind + "_error"})
		if failOpen || g.action == actLog {
			return text, false
		}
		subject := "请求"
		if stage == stageOutput {
			subject = "响应"
		}
		v.block(g, stage, kind+"_error", "内容安全服务暂不可用，"+subject+"已被拦截")
		return text, true
	}
	if res.truncated || len(sent) < len(text) {
		v.addHit(Hit{Guardrail: g.name, Category: kind + "_truncated"})
	}
	if !res.flagged {
		// The provider did not object but rewrote the text on its own authority (Bedrock: ANONYMIZED).
		if res.masked != nil && g.action != actLog && *res.masked != sent {
			for _, c := range res.categories {
				if c = cleanCategory(c); c != "" {
					v.addHit(Hit{Guardrail: g.name, Category: c})
				}
			}
			if !canMask {
				// A stream that was not held back cannot be rewritten: delivering the unmasked text would
				// ignore the provider's verdict.
				v.block(g, stage, kind+"_anonymize", "")
				return text, true
			}
			text = *res.masked + text[len(sent):]
			v.Masked++
		}
		return text, false
	}
	first := kind
	for i, c := range res.categories {
		c = cleanCategory(c)
		if c == "" {
			continue
		}
		if i == 0 {
			first = c
		}
		v.addHit(Hit{Guardrail: g.name, Category: c})
	}
	if len(res.categories) == 0 {
		v.addHit(Hit{Guardrail: g.name, Category: first})
	}
	switch g.action {
	case actBlock:
		msg := ""
		if m, ok := g.remote.(remoteMessenger); ok {
			msg = m.blockMessage(stage)
		}
		v.block(g, stage, first, msg)
		return text, true
	case actMask:
		if canMask && res.masked != nil {
			text = *res.masked + text[len(sent):] // anything beyond the cap was not seen and is kept as is
			v.Masked++
		}
	}
	return text, false
}

func cleanCategory(c string) string {
	return truncateRunes(strings.ToValidUTF8(strings.TrimSpace(c), "?"), 64)
}

// splitRunes cuts text into pieces of at most maxRunes characters, at most maxChunks of them. fromTail
// keeps the END of an over-long text (streams: the newest output matters), otherwise the beginning.
// truncated reports that part of the text is not covered.
func splitRunes(text string, maxRunes, maxChunks int, fromTail bool) (chunks []string, truncated bool) {
	if maxRunes <= 0 || text == "" {
		return []string{text}, false
	}
	if len(text) <= maxRunes { // bytes >= runes: certainly short enough
		return []string{text}, false
	}
	if total := utf8.RuneCountInString(text); total > maxRunes*maxChunks {
		truncated = true
		if fromTail {
			skip := total - maxRunes*maxChunks
			i := 0
			for ; skip > 0; skip-- {
				_, w := utf8.DecodeRuneInString(text[i:])
				i += w
			}
			text = text[i:]
		}
	}
	for text != "" && len(chunks) < maxChunks {
		i := 0
		for n := 0; n < maxRunes && i < len(text); n++ {
			_, w := utf8.DecodeRuneInString(text[i:])
			i += w
		}
		chunks = append(chunks, text[:i])
		text = text[i:]
	}
	return chunks, truncated
}

// checkChunks runs fn over every chunk concurrently and merges the answers: flagged if any chunk is,
// categories concatenated in chunk order (deduplicated). The first error wins.
func checkChunks(ctx context.Context, chunks []string, fn func(ctx context.Context, chunk string) (remoteResult, error)) (remoteResult, error) {
	if len(chunks) == 1 {
		return fn(ctx, chunks[0])
	}
	type out struct {
		res remoteResult
		err error
	}
	outs := make([]out, len(chunks))
	done := make(chan int, len(chunks))
	for i := range chunks {
		go func(i int) {
			outs[i].res, outs[i].err = fn(ctx, chunks[i])
			done <- i
		}(i)
	}
	for range chunks {
		<-done
	}
	var merged remoteResult
	seen := map[string]bool{}
	for i := range outs {
		if outs[i].err != nil {
			return remoteResult{}, outs[i].err
		}
		r := &outs[i].res
		merged.flagged = merged.flagged || r.flagged
		for _, c := range r.categories {
			if !seen[c] {
				seen[c] = true
				merged.categories = append(merged.categories, c)
			}
		}
	}
	return merged, nil
}

// endpointURL validates a provider base URL and returns it without a trailing slash.
func endpointURL(raw, field string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if !validHTTPURL(raw) {
		return "", fmt.Errorf("%s 必须是 http 或 https 地址", field)
	}
	return raw, nil
}

func cloneHeaders(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = v
	}
	return out
}
