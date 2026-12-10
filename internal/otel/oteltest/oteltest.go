// Package oteltest is a minimal OTLP/HTTP receiver for tests: it accepts protobuf export requests (gzip or
// plain) and decodes them with a decoder written independently of the exporter's encoder, straight from the
// opentelemetry-proto field numbers.
package oteltest

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// Span is a decoded span.
type Span struct {
	TraceID, SpanID, ParentSpanID string // lowercase hex; ParentSpanID "" for a root span
	TraceState, Name              string
	Kind                          int
	Start, End                    time.Time
	Attrs                         map[string]any // string, bool, int64, float64 or []string
	StatusCode                    int
	StatusMessage                 string
	Flags                         uint32
	Resource                      map[string]any
	Scope                         string
}

// LogRecord is a decoded log record.
type LogRecord struct {
	Time            time.Time
	Severity        int
	SeverityText    string
	Body            string
	Attrs           map[string]any
	TraceID, SpanID string
	Resource        map[string]any
}

// Metric is a decoded metric (name and number of data points; enough for presence checks).
type Metric struct {
	Name, Unit string
	Histogram  bool
	Points     []map[string]any // attributes of each data point
	Counts     []uint64         // histogram counts
	IntSums    []int64
}

// Collector is an in-process OTLP/HTTP receiver.
type Collector struct {
	*httptest.Server
	mu      sync.Mutex
	spans   []Span
	logs    []LogRecord
	metrics []Metric
	headers []http.Header
	// Status, when set, decides the response of the n-th request (1-based); 0 means 200.
	Status func(n int) int
	n      int
}

// NewCollector starts the receiver; Close it when done.
func NewCollector() *Collector {
	c := &Collector{}
	c.Server = httptest.NewServer(http.HandlerFunc(c.handle))
	return c
}

func (c *Collector) handle(w http.ResponseWriter, r *http.Request) {
	var rd io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "bad gzip", 400)
			return
		}
		rd = zr
	}
	body, _ := io.ReadAll(rd)
	c.mu.Lock()
	c.n++
	n := c.n
	c.headers = append(c.headers, r.Header.Clone())
	status := 0
	if c.Status != nil {
		status = c.Status(n)
	}
	c.mu.Unlock()
	if status != 0 && status != 200 {
		w.WriteHeader(status)
		return
	}
	if r.Header.Get("Content-Type") != "application/x-protobuf" {
		http.Error(w, "unsupported content type", 415)
		return
	}
	var err error
	switch r.URL.Path {
	case "/v1/traces", "/api/public/otel/v1/traces":
		var spans []Span
		if spans, err = DecodeTraces(body); err == nil {
			c.mu.Lock()
			c.spans = append(c.spans, spans...)
			c.mu.Unlock()
		}
	case "/v1/logs":
		var recs []LogRecord
		if recs, err = DecodeLogs(body); err == nil {
			c.mu.Lock()
			c.logs = append(c.logs, recs...)
			c.mu.Unlock()
		}
	case "/v1/metrics":
		var ms []Metric
		if ms, err = DecodeMetrics(body); err == nil {
			c.mu.Lock()
			c.metrics = append(c.metrics, ms...)
			c.mu.Unlock()
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(200)
}

func (c *Collector) Spans() []Span {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Span(nil), c.spans...)
}

func (c *Collector) Logs() []LogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]LogRecord(nil), c.logs...)
}

func (c *Collector) Metrics() []Metric {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Metric(nil), c.metrics...)
}

func (c *Collector) Headers() []http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]http.Header(nil), c.headers...)
}

// WaitSpans polls until at least n spans arrived or the timeout passed.
func (c *Collector) WaitSpans(n int, timeout time.Duration) []Span {
	deadline := time.Now().Add(timeout)
	for {
		if s := c.Spans(); len(s) >= n || time.Now().After(deadline) {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- wire decoding ----

type field struct {
	num  int
	wt   int
	u    uint64
	data []byte
}

func readVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, -1
}

func fields(b []byte) ([]field, error) {
	var out []field
	for len(b) > 0 {
		tag, n := readVarint(b)
		if n < 0 {
			return nil, errors.New("bad tag")
		}
		b = b[n:]
		f := field{num: int(tag >> 3), wt: int(tag & 7)}
		switch f.wt {
		case 0:
			v, m := readVarint(b)
			if m < 0 {
				return nil, errors.New("bad varint")
			}
			f.u, b = v, b[m:]
		case 1:
			if len(b) < 8 {
				return nil, errors.New("short fixed64")
			}
			f.u, b = binary.LittleEndian.Uint64(b), b[8:]
		case 5:
			if len(b) < 4 {
				return nil, errors.New("short fixed32")
			}
			f.u, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		case 2:
			l, m := readVarint(b)
			if m < 0 || uint64(len(b)-m) < l {
				return nil, errors.New("bad length")
			}
			f.data, b = b[m:m+int(l)], b[m+int(l):]
		default:
			return nil, fmt.Errorf("wire type %d", f.wt)
		}
		out = append(out, f)
	}
	return out, nil
}

func anyValue(b []byte) (any, error) {
	fs, err := fields(b)
	if err != nil {
		return nil, err
	}
	if len(fs) != 1 {
		return nil, fmt.Errorf("AnyValue with %d members", len(fs))
	}
	f := fs[0]
	switch f.num {
	case 1:
		return string(f.data), nil
	case 2:
		return f.u == 1, nil
	case 3:
		return int64(f.u), nil
	case 4:
		return math.Float64frombits(f.u), nil
	case 5:
		vs, err := fields(f.data)
		if err != nil {
			return nil, err
		}
		arr := []string{}
		for _, v := range vs {
			x, err := anyValue(v.data)
			if err != nil {
				return nil, err
			}
			arr = append(arr, fmt.Sprint(x))
		}
		return arr, nil
	}
	return nil, fmt.Errorf("AnyValue member %d", f.num)
}

func attrs(fs []field, num int) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range fs {
		if f.num != num {
			continue
		}
		kv, err := fields(f.data)
		if err != nil {
			return nil, err
		}
		var key string
		var val any
		for _, x := range kv {
			switch x.num {
			case 1:
				key = string(x.data)
			case 2:
				if val, err = anyValue(x.data); err != nil {
					return nil, err
				}
			}
		}
		out[key] = val
	}
	return out, nil
}

func nanos(u uint64) time.Time { return time.Unix(0, int64(u)) }

// walk iterates request → resource container (1) → scope container (2) → items (2), handing each item's
// fields with the decoded resource attributes and scope name.
func walk(body []byte, item func(fs []field, res map[string]any, scope string) error) error {
	top, err := fields(body)
	if err != nil {
		return err
	}
	for _, rc := range top {
		if rc.num != 1 {
			continue
		}
		rfs, err := fields(rc.data)
		if err != nil {
			return err
		}
		res := map[string]any{}
		for _, f := range rfs {
			if f.num == 1 {
				r, err := fields(f.data)
				if err != nil {
					return err
				}
				if res, err = attrs(r, 1); err != nil {
					return err
				}
			}
		}
		for _, f := range rfs {
			if f.num != 2 {
				continue
			}
			sfs, err := fields(f.data)
			if err != nil {
				return err
			}
			scope := ""
			for _, s := range sfs {
				if s.num == 1 {
					sc, err := fields(s.data)
					if err != nil {
						return err
					}
					for _, x := range sc {
						if x.num == 1 {
							scope = string(x.data)
						}
					}
				}
			}
			for _, s := range sfs {
				if s.num != 2 {
					continue
				}
				ifs, err := fields(s.data)
				if err != nil {
					return err
				}
				if err := item(ifs, res, scope); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// DecodeTraces decodes an ExportTraceServiceRequest.
func DecodeTraces(body []byte) ([]Span, error) {
	var out []Span
	err := walk(body, func(fs []field, res map[string]any, scope string) error {
		sp := Span{Resource: res, Scope: scope}
		var err error
		if sp.Attrs, err = attrs(fs, 9); err != nil {
			return err
		}
		for _, f := range fs {
			switch f.num {
			case 1:
				if len(f.data) != 16 {
					return errors.New("trace_id must be 16 bytes")
				}
				sp.TraceID = hex.EncodeToString(f.data)
			case 2:
				if len(f.data) != 8 {
					return errors.New("span_id must be 8 bytes")
				}
				sp.SpanID = hex.EncodeToString(f.data)
			case 3:
				sp.TraceState = string(f.data)
			case 4:
				sp.ParentSpanID = hex.EncodeToString(f.data)
			case 5:
				sp.Name = string(f.data)
			case 6:
				sp.Kind = int(f.u)
			case 7:
				sp.Start = nanos(f.u)
			case 8:
				sp.End = nanos(f.u)
			case 15:
				st, err := fields(f.data)
				if err != nil {
					return err
				}
				for _, x := range st {
					switch x.num {
					case 2:
						sp.StatusMessage = string(x.data)
					case 3:
						sp.StatusCode = int(x.u)
					}
				}
			case 16:
				sp.Flags = uint32(f.u)
			}
		}
		out = append(out, sp)
		return nil
	})
	return out, err
}

// DecodeLogs decodes an ExportLogsServiceRequest.
func DecodeLogs(body []byte) ([]LogRecord, error) {
	var out []LogRecord
	err := walk(body, func(fs []field, res map[string]any, _ string) error {
		r := LogRecord{Resource: res}
		var err error
		if r.Attrs, err = attrs(fs, 6); err != nil {
			return err
		}
		for _, f := range fs {
			switch f.num {
			case 1:
				r.Time = nanos(f.u)
			case 2:
				r.Severity = int(f.u)
			case 3:
				r.SeverityText = string(f.data)
			case 5:
				v, err := anyValue(f.data)
				if err != nil {
					return err
				}
				r.Body = fmt.Sprint(v)
			case 9:
				r.TraceID = hex.EncodeToString(f.data)
			case 10:
				r.SpanID = hex.EncodeToString(f.data)
			}
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// DecodeMetrics decodes an ExportMetricsServiceRequest (sums and histograms).
func DecodeMetrics(body []byte) ([]Metric, error) {
	var out []Metric
	err := walk(body, func(fs []field, _ map[string]any, _ string) error {
		m := Metric{}
		for _, f := range fs {
			switch f.num {
			case 1:
				m.Name = string(f.data)
			case 3:
				m.Unit = string(f.data)
			case 7, 9:
				m.Histogram = f.num == 9
				dfs, err := fields(f.data)
				if err != nil {
					return err
				}
				for _, d := range dfs {
					if d.num != 1 {
						continue
					}
					pfs, err := fields(d.data)
					if err != nil {
						return err
					}
					attrField := 7
					if m.Histogram {
						attrField = 9
					}
					a, err := attrs(pfs, attrField)
					if err != nil {
						return err
					}
					m.Points = append(m.Points, a)
					for _, p := range pfs {
						if m.Histogram && p.num == 4 {
							m.Counts = append(m.Counts, p.u)
						}
						if !m.Histogram && p.num == 6 {
							m.IntSums = append(m.IntSums, int64(p.u))
						}
					}
				}
			}
		}
		out = append(out, m)
		return nil
	})
	return out, err
}
