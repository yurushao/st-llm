package observe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// elasticSink indexes spend logs into Elasticsearch / OpenSearch through the bulk API (POST <endpoint>/_bulk,
// NDJSON, optionally gzip'd). Each log is an `index` action whose _id is the request id, so a retried batch
// overwrites rather than duplicates. The index name is a pattern over the log's end time in UTC
// (%Y %m %d %H; default "stllm-logs-%Y.%m.%d").
//
// Per-item results are honoured: items the server answers with 429 / 5xx are retried (twice), items rejected
// with another 4xx (mapping conflicts, ...) are not retried and surface in the returned error.
type elasticSink struct {
	name     string
	url      string
	index    string
	auth     string // Authorization header value, "" = none
	headers  map[string]string
	chunk    int
	compress bool
	client   *http.Client
	backoff  time.Duration
}

const esMaxBulkBytes = 8 << 20

func newElasticSink(c config.Callback, name string) (*elasticSink, error) {
	ep := strings.TrimRight(strings.TrimSpace(firstNonEmptyStr(c.Endpoint, c.URL)), "/")
	if !validHTTPURL(ep) || strings.ContainsAny(ep, "?#") {
		return nil, fmt.Errorf("%s 回调需要以 http:// 或 https:// 开头的 endpoint", name)
	}
	index := strings.TrimSpace(c.Index)
	if index == "" {
		index = "stllm-logs-%Y.%m.%d"
	}
	if probe := esIndexName(index, time.Unix(0, 0)); probe != strings.ToLower(probe) || strings.ContainsAny(probe, ` "*\<|,>/?#%`) ||
		strings.HasPrefix(probe, "-") || strings.HasPrefix(probe, "_") || strings.HasPrefix(probe, "+") {
		return nil, fmt.Errorf("%s 回调的 index 无效 (小写，不含空格与特殊字符；可用 %%Y %%m %%d %%H)", name)
	}
	s := &elasticSink{name: name, url: ep + "/_bulk", index: index, headers: c.Headers, chunk: c.BatchSize,
		compress: boolOr(c.Compress, true), backoff: 200 * time.Millisecond}
	if s.chunk <= 0 {
		s.chunk = 500
	}
	switch {
	case c.APIKey != "":
		s.auth = "ApiKey " + c.APIKey
	case c.Username != "" || c.Password != "":
		s.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
	}
	var err error
	if s.client, err = newSinkHTTPClient(30*time.Second, c.SkipTLSVerify, c.CAFile); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *elasticSink) Name() string { return s.name }

func esIndexName(pattern string, t time.Time) string {
	if !strings.Contains(pattern, "%") {
		return pattern
	}
	t = t.UTC()
	return strings.NewReplacer("%Y", t.Format("2006"), "%m", t.Format("01"), "%d", t.Format("02"), "%H", t.Format("15")).Replace(pattern)
}

type esItem struct {
	id   string
	data []byte // action line + source line, each newline-terminated
}

func (s *elasticSink) item(l *core.SpendLog) (esItem, bool) {
	t := l.EndTime
	if t.IsZero() {
		t = l.StartTime
	}
	if t.IsZero() {
		t = time.Now()
	}
	meta := map[string]any{"_index": esIndexName(s.index, t)}
	if l.RequestID != "" {
		meta["_id"] = l.RequestID
	}
	action, err := json.Marshal(map[string]any{"index": meta})
	if err != nil {
		return esItem{}, false
	}
	type doc struct {
		Timestamp string `json:"@timestamp"`
		*core.SpendLog
		Charges []core.Charge `json:"charges,omitempty"` // shadows the embedded field: internal, never exported
	}
	src, err := json.Marshal(doc{Timestamp: isoTime(t), SpendLog: l})
	if err != nil {
		return esItem{}, false
	}
	data := make([]byte, 0, len(action)+len(src)+2)
	data = append(append(append(append(data, action...), '\n'), src...), '\n')
	return esItem{id: l.RequestID, data: data}, true
}

func (s *elasticSink) Write(ctx context.Context, logs []core.SpendLog) error {
	var (
		batch    []esItem
		size     int
		rejected int
		firstRej string
	)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n, reason, err := s.bulk(ctx, batch)
		batch, size = batch[:0], 0
		rejected += n
		if firstRej == "" {
			firstRej = reason
		}
		return err
	}
	for i := range logs {
		it, ok := s.item(&logs[i])
		if !ok {
			continue
		}
		if len(batch) >= s.chunk || (len(batch) > 0 && size+len(it.data) > esMaxBulkBytes) {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, it)
		size += len(it.data)
	}
	if err := flush(); err != nil {
		return err
	}
	if rejected > 0 {
		return fmt.Errorf("%s: %d/%d documents rejected (first: %s)", s.name, rejected, len(logs), truncate(firstRej, 300))
	}
	return nil
}

type esBulkResponse struct {
	Errors bool `json:"errors"`
	Items  []map[string]struct {
		ID     string `json:"_id"`
		Status int    `json:"status"`
		Error  *struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"error"`
	} `json:"items"`
}

// bulk sends items, re-sending the ones the server asks to retry. It returns the number of documents finally
// rejected with the first rejection reason; err is set only when a whole request failed.
func (s *elasticSink) bulk(ctx context.Context, items []esItem) (rejected int, reason string, err error) {
	for round := 0; ; round++ {
		var payload bytes.Buffer
		for _, it := range items {
			payload.Write(it.data)
		}
		body := payload.Bytes()
		if s.compress {
			body = gzipBytes(body)
		}
		_, resp, serr := sendRetry(ctx, s.client, 3, s.backoff, func(ctx context.Context) (*http.Request, error) {
			req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
			if rerr != nil {
				return nil, errors.New("invalid request URL")
			}
			for k, v := range s.headers {
				req.Header.Set(k, v)
			}
			req.Header.Set("Content-Type", "application/x-ndjson")
			if s.compress {
				req.Header.Set("Content-Encoding", "gzip")
			}
			if s.auth != "" {
				req.Header.Set("Authorization", s.auth)
			}
			return req, nil
		})
		if serr != nil {
			return rejected, reason, fmt.Errorf("%s _bulk: %w", s.name, serr)
		}
		var br esBulkResponse
		if jerr := json.Unmarshal(resp, &br); jerr != nil {
			return rejected, reason, fmt.Errorf("%s _bulk: unreadable response: %v", s.name, jerr)
		}
		if !br.Errors {
			return rejected, reason, nil
		}
		if len(br.Items) != len(items) {
			return rejected, reason, fmt.Errorf("%s _bulk: %d results for %d documents", s.name, len(br.Items), len(items))
		}
		var again []esItem
		for i, res := range br.Items {
			for _, r := range res { // one entry, keyed by the action name
				switch {
				case r.Status < 300:
				case r.Status == http.StatusTooManyRequests || r.Status >= 500:
					again = append(again, items[i])
					if reason == "" && r.Error != nil {
						reason = fmt.Sprintf("status=%d %s: %s", r.Status, r.Error.Type, r.Error.Reason)
					}
				default:
					rejected++
					if r.Error != nil && (reason == "" || rejected == 1) {
						reason = fmt.Sprintf("status=%d %s: %s", r.Status, r.Error.Type, r.Error.Reason)
					}
				}
			}
		}
		if len(again) == 0 {
			return rejected, reason, nil
		}
		if round >= 2 {
			return rejected + len(again), reason, nil
		}
		if werr := sleepCtx(ctx, s.backoff<<round); werr != nil {
			return rejected + len(again), reason, nil
		}
		items = again
	}
}

func (s *elasticSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
