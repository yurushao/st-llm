package observe

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // Content-MD5 is mandated by the SLS API
	"crypto/sha1" //nolint:gosec // hmac-sha1 is the only signature method the SLS API offers
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// slsSink writes spend logs to 阿里云日志服务 (SLS) through the PutLogs API:
//
//	POST https://<project>.<endpoint>/logstores/<logstore>/shards/lb
//	body: protobuf LogGroup, compressed with deflate (zlib, RFC 1950)
//	auth: "Authorization: LOG <AccessKeyId>:<base64(hmac-sha1(secret, string-to-sign))>"
//
// Implemented from the official documentation (request signature V1, common request headers, PutLogs) and the
// LogGroup definition in aliyun-log-go-sdk's log.proto. It has only been tested against a local fake that
// re-computes the signature and decodes the protobuf; it is NOT verified against a real SLS account.
type slsSink struct {
	url      string // https://project.endpoint/logstores/<logstore>/shards/lb
	resource string // /logstores/<logstore>/shards/lb
	ak, sk   string
	token    string
	topic    string
	source   string
	chunk    int
	compress bool
	client   *http.Client
	backoff  time.Duration
	now      func() time.Time
}

const (
	slsMaxRawBytes   = 2500 << 10 // the documented x-log-bodyrawsize range ends at 3 MiB
	slsMaxValueBytes = 1 << 20    // documented per-value recommendation
	slsAPIVersion    = "0.6.0"
)

func newSLSSink(c config.Callback) (*slsSink, error) {
	project, logstore := strings.TrimSpace(c.Project), strings.TrimSpace(c.Logstore)
	if project == "" || logstore == "" {
		return nil, errors.New("aliyun_sls 回调需要配置 project 与 logstore")
	}
	if strings.ContainsAny(project, "/.?# ") || strings.ContainsAny(logstore, "/?# ") {
		return nil, errors.New("aliyun_sls 回调的 project / logstore 名称无效")
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return nil, errors.New("aliyun_sls 回调需要配置 access_key 与 secret_key")
	}
	ep := strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	if ep == "" {
		return nil, errors.New("aliyun_sls 回调需要配置 endpoint (例如 cn-hangzhou.log.aliyuncs.com)")
	}
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return nil, errors.New("aliyun_sls 回调的 endpoint 无效")
	}
	chunk := c.BatchSize
	if chunk <= 0 || chunk > 4096 {
		chunk = 1000
	}
	source := c.Source
	if source == "" {
		source, _ = os.Hostname()
	}
	client, err := newSinkHTTPClient(15*time.Second, c.SkipTLSVerify, c.CAFile)
	if err != nil {
		return nil, err
	}
	resource := "/logstores/" + logstore + "/shards/lb"
	return &slsSink{
		url: u.Scheme + "://" + project + "." + u.Host + resource, resource: resource,
		ak: c.AccessKey, sk: c.SecretKey, token: c.SessionToken, topic: c.Topic, source: source,
		chunk: chunk, compress: boolOr(c.Compress, true), client: client, backoff: 200 * time.Millisecond, now: time.Now,
	}, nil
}

func (s *slsSink) Name() string { return "aliyun_sls" }

func (s *slsSink) Write(ctx context.Context, logs []core.SpendLog) error {
	var group []byte // encoded Logs fields of the current LogGroup
	n := 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		body := s.finishGroup(group)
		group, n = group[:0], 0
		return s.put(ctx, body)
	}
	for i := range logs {
		rec := slsLog(&logs[i])
		if len(group)+len(rec) > slsMaxRawBytes || n >= s.chunk {
			if err := flush(); err != nil {
				return err
			}
		}
		group = pbBytes(group, 1, rec)
		n++
	}
	return flush()
}

// finishGroup appends Topic (3), Source (4) and the LogTags (6) to the encoded logs.
func (s *slsSink) finishGroup(logs []byte) []byte {
	out := append([]byte(nil), logs...)
	if s.topic != "" {
		out = pbString(out, 3, s.topic)
	}
	if s.source != "" {
		out = pbString(out, 4, s.source)
	}
	tag := pbString(pbString(nil, 1, "__client__"), 2, "stllm")
	return pbBytes(out, 6, tag)
}

func (s *slsSink) put(ctx context.Context, raw []byte) error {
	body := raw
	if s.compress {
		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		body = zb.Bytes()
	}
	sum := md5.Sum(body) //nolint:gosec
	contentMD5 := strings.ToUpper(hex.EncodeToString(sum[:]))
	_, _, err := sendRetry(ctx, s.client, 3, s.backoff, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("invalid SLS URL")
		}
		h := req.Header
		h.Set("Content-Type", "application/x-protobuf")
		h.Set("Content-MD5", contentMD5)
		h.Set("Date", s.now().UTC().Format(http.TimeFormat))
		h.Set("x-log-apiversion", slsAPIVersion)
		h.Set("x-log-signaturemethod", "hmac-sha1")
		h.Set("x-log-bodyrawsize", strconv.Itoa(len(raw)))
		if s.compress {
			h.Set("x-log-compresstype", "deflate")
		}
		if s.token != "" {
			h.Set("x-acs-security-token", s.token)
		}
		h.Set("Authorization", "LOG "+s.ak+":"+slsSignature(s.sk, req.Method, s.resource, nil, h))
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("aliyun_sls PutLogs: %w", err)
	}
	return nil
}

// slsSignature computes the V1 request signature:
//
//	base64(hmac-sha1(secret, VERB \n Content-MD5 \n Content-Type \n Date \n CanonicalizedLOGHeaders \n CanonicalizedResource))
//
// CanonicalizedLOGHeaders are the x-log-* / x-acs-* headers, lower-cased, sorted by name, "name:value" joined
// by newlines; CanonicalizedResource is the path plus the query parameters sorted by name ("k=v" joined by &).
func slsSignature(secret, method, path string, query url.Values, h http.Header) string {
	var b strings.Builder
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(h.Get("Content-MD5"))
	b.WriteByte('\n')
	b.WriteString(h.Get("Content-Type"))
	b.WriteByte('\n')
	b.WriteString(h.Get("Date"))
	b.WriteByte('\n')
	var names []string
	vals := map[string]string{}
	for k, v := range h {
		lk := strings.ToLower(k)
		if (strings.HasPrefix(lk, "x-log-") || strings.HasPrefix(lk, "x-acs-")) && len(v) > 0 {
			names = append(names, lk)
			vals[lk] = v[0]
		}
	}
	sort.Strings(names)
	for _, k := range names {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(vals[k])
		b.WriteByte('\n')
	}
	b.WriteString(path)
	if len(query) > 0 {
		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i == 0 {
				b.WriteByte('?')
			} else {
				b.WriteByte('&')
			}
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(query.Get(k))
		}
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// slsLog encodes one spend log as an SLS Log message: Time (1, unix seconds), Contents (2, key/value pairs
// with every value rendered as a string), TimeNs (4, fixed32 nanosecond part).
func slsLog(l *core.SpendLog) []byte {
	t := l.EndTime
	if t.IsZero() {
		t = l.StartTime
	}
	if t.IsZero() {
		t = time.Now()
	}
	out := pbVarint(nil, 1, uint64(t.Unix()))
	for _, kv := range flattenLog(l) {
		v := kv[1]
		if len(v) > slsMaxValueBytes {
			v = strings.ToValidUTF8(v[:slsMaxValueBytes], "")
		}
		out = pbBytes(out, 2, pbString(pbString(nil, 1, kv[0]), 2, v))
	}
	return pbFixed32(out, 4, uint32(t.Nanosecond()))
}

// flattenLog renders a spend log as sorted key/value string pairs (JSON field names; strings as is, other
// values as their JSON text; empty strings, nulls and the internal charge list are left out).
func flattenLog(l *core.SpendLog) [][2]string {
	raw, err := json.Marshal(l)
	if err != nil {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	delete(m, "charges")
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		var s string
		if len(v) > 0 && v[0] == '"' {
			if json.Unmarshal(v, &s) != nil || s == "" {
				continue
			}
		} else {
			s = string(v)
			if s == "null" {
				continue
			}
		}
		out = append(out, [2]string{k, s})
	}
	return out
}

// ---- minimal protobuf wire encoder (only what LogGroup needs) ----

func pbUvarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbVarint(b []byte, field int, v uint64) []byte {
	return pbUvarint(pbUvarint(b, uint64(field)<<3), v)
}

func pbBytes(b []byte, field int, v []byte) []byte {
	b = pbUvarint(b, uint64(field)<<3|2)
	b = pbUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func pbString(b []byte, field int, v string) []byte {
	b = pbUvarint(b, uint64(field)<<3|2)
	b = pbUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func pbFixed32(b []byte, field int, v uint32) []byte {
	b = pbUvarint(b, uint64(field)<<3|5)
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func (s *slsSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
