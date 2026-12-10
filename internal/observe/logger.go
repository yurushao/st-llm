package observe

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"

	"stllm/internal/config"
)

const redacted = "[REDACTED]"

var (
	// name: value / name=value / "name":"value" pairs whose name marks the value as a credential.
	reSecretKV = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|x-goog-api-key|ocp-apim-subscription-key|api[-_]?key|access[-_]?token|refresh[-_]?token|secret[-_]?key|master[-_]?key|password|passwd|secret|token|signature|sign)(\\?["']?\s*[:=]\s*\\?["']?)((?:(?:bearer|basic)\s+)?[^\s"'\\,;&]+)`)
	// key= is only treated as a secret in query-string position (after ? or &).
	reQueryKey = regexp.MustCompile(`(?i)([?&]key=)([^&\s"']+)`)
	reBearer   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})`)
	reSKKey    = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{6,}`)
	reUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s@"']+@`)
)

// sensitiveAttrKeys are attribute names whose whole value is replaced regardless of its content.
var sensitiveAttrKeys = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {}, "x-api-key": {}, "api-key": {}, "api_key": {}, "apikey": {},
	"password": {}, "passwd": {}, "secret": {}, "secret_key": {}, "master_key": {}, "token": {}, "access_token": {},
	"cookie": {}, "set-cookie": {}, "sign": {}, "signature": {},
}

// RedactSecrets masks credentials embedded in free text: bearer/basic tokens, sk-… keys, api-key style header
// values, api_key=/key=/token= query parameters and URL userinfo.
func RedactSecrets(s string) string {
	if len(s) < 6 {
		return s
	}
	if strings.ContainsAny(s, ":=") {
		s = reSecretKV.ReplaceAllString(s, "${1}${2}"+redacted)
		s = reQueryKey.ReplaceAllString(s, "${1}"+redacted)
	}
	s = reBearer.ReplaceAllString(s, "${1} "+redacted)
	if strings.Contains(s, "sk-") {
		s = reSKKey.ReplaceAllString(s, "sk-"+redacted)
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		s = reUserinfo.ReplaceAllString(s, "${1}"+redacted+"@")
	}
	return s
}

var reTokenSegment = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,}$`)

// RedactURL renders a URL safe for logs: userinfo and the query string are removed and long token-like path
// segments (bot webhook keys) are masked.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[invalid-url]"
	}
	segs := strings.Split(u.EscapedPath(), "/")
	for i, seg := range segs {
		if reTokenSegment.MatchString(seg) {
			segs[i] = "***"
		}
	}
	out := u.Scheme + "://" + u.Host + strings.Join(segs, "/")
	if u.RawQuery != "" {
		out += "?***"
	}
	return out
}

// redactErr returns err's text with credentials and URLs' secrets removed. *url.Error (returned by net/http)
// embeds the full request URL, so it is unwrapped to its cause.
func redactErr(err error) string {
	if err == nil {
		return ""
	}
	if ue, ok := err.(*url.Error); ok && ue.Err != nil {
		return RedactSecrets(ue.Op + ": " + ue.Err.Error())
	}
	return RedactSecrets(err.Error())
}

// NewLogger builds a slog.Logger (json|text, level) writing to w, whose handler redacts secrets in string
// attributes and messages (bearer tokens, sk-… keys, api-key header values, api_key=/key= query params,
// URL userinfo). Attributes named like a credential (authorization, api_key, password ...) are fully masked.
func NewLogger(cfg config.Logging, w io.Writer) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	var level slog.Level
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}
	return slog.New(&redactHandler{next: h})
}

// redactHandler wraps another handler and scrubs secrets before records reach it.
type redactHandler struct{ next slog.Handler }

func (h *redactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, RedactSecrets(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, nr)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return &redactHandler{next: h.next.WithAttrs(out)}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{next: h.next.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		group := v.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if _, sensitive := sensitiveAttrKeys[strings.ToLower(a.Key)]; sensitive {
		if v.Kind() == slog.KindString && v.String() == "" {
			return slog.Attr{Key: a.Key, Value: v}
		}
		return slog.String(a.Key, redacted)
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactSecrets(v.String()))
	case slog.KindAny:
		switch x := v.Any().(type) {
		case nil:
			return slog.Attr{Key: a.Key, Value: v}
		case error:
			return slog.String(a.Key, redactErr(x))
		case fmt.Stringer:
			return slog.String(a.Key, RedactSecrets(safeString(x)))
		case []byte:
			return slog.String(a.Key, RedactSecrets(string(x)))
		case []string:
			out := make([]string, len(x))
			for i, s := range x {
				out[i] = RedactSecrets(s)
			}
			return slog.Any(a.Key, out)
		case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
			return slog.Attr{Key: a.Key, Value: v}
		default:
			// Arbitrary structures (maps, structs) are flattened to text so nothing escapes the scrubber.
			return slog.String(a.Key, RedactSecrets(fmt.Sprintf("%+v", x)))
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}

func safeString(s fmt.Stringer) (out string) {
	defer func() {
		if recover() != nil {
			out = "[panic in String()]"
		}
	}()
	return s.String()
}
