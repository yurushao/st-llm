package otel

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Meter aggregates cumulative histograms and monotonic sums with a bounded number of series per instrument.
// It is safe for concurrent use; Collect returns a consistent snapshot for export.
type Meter struct {
	mu        sync.Mutex
	start     time.Time
	maxSeries int
	insts     []*instrument
	byName    map[string]*instrument
}

type instrument struct {
	name, desc, unit string
	bounds           []float64 // nil = sum
	isInt            bool
	series           map[string]*series
	order            []string
}

type series struct {
	attrs   []KV
	count   uint64
	sum     float64
	isum    int64
	buckets []uint64
}

// overflowKey is the series every label set beyond the cap is folded into (OpenTelemetry's
// `otel.metric.overflow` convention).
const overflowKey = "\x00overflow"

// NewMeter returns a meter keeping at most maxSeries attribute sets per instrument (default 2000).
func NewMeter(maxSeries int) *Meter {
	if maxSeries <= 0 {
		maxSeries = 2000
	}
	return &Meter{start: time.Now(), maxSeries: maxSeries, byName: map[string]*instrument{}}
}

func (m *Meter) inst(name, desc, unit string, bounds []float64, isInt bool) *instrument {
	in := m.byName[name]
	if in == nil {
		in = &instrument{name: name, desc: desc, unit: unit, bounds: bounds, isInt: isInt, series: map[string]*series{}}
		m.byName[name] = in
		m.insts = append(m.insts, in)
	}
	return in
}

func attrKey(attrs []KV) string {
	var b strings.Builder
	for i := range attrs {
		a := &attrs[i]
		b.WriteString(a.Key)
		b.WriteByte(0x1f)
		switch a.kind {
		case vString:
			b.WriteString(a.s)
		case vBool, vInt:
			b.WriteByte(byte('0' + a.i&1))
		}
		b.WriteByte(0x1e)
	}
	return b.String()
}

func (m *Meter) seriesFor(in *instrument, attrs []KV) *series {
	key := attrKey(attrs)
	s := in.series[key]
	if s != nil {
		return s
	}
	if len(in.series) >= m.maxSeries {
		if s = in.series[overflowKey]; s == nil {
			s = &series{attrs: []KV{Bool("otel.metric.overflow", true)}}
			if in.bounds != nil {
				s.buckets = make([]uint64, len(in.bounds)+1)
			}
			in.series[overflowKey] = s
			in.order = append(in.order, overflowKey)
		}
		return s
	}
	s = &series{attrs: append([]KV(nil), attrs...)}
	if in.bounds != nil {
		s.buckets = make([]uint64, len(in.bounds)+1)
	}
	in.series[key] = s
	in.order = append(in.order, key)
	return s
}

// Observe records one histogram measurement. bounds must be the same slice for every call with this name.
func (m *Meter) Observe(name, desc, unit string, bounds []float64, v float64, attrs []KV) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.seriesFor(m.inst(name, desc, unit, bounds, false), attrs)
	s.count++
	s.sum += v
	s.buckets[sort.SearchFloat64s(bounds, v)]++ // bucket i holds values <= bounds[i]
}

// AddInt adds to a monotonic integer counter (negative values are ignored).
func (m *Meter) AddInt(name, desc, unit string, v int64, attrs []KV) {
	if v <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seriesFor(m.inst(name, desc, unit, nil, true), attrs).isum += v
}

// Add adds to a monotonic floating-point counter (negative values are ignored).
func (m *Meter) Add(name, desc, unit string, v float64, attrs []KV) {
	if v <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seriesFor(m.inst(name, desc, unit, nil, false), attrs).sum += v
}

// Collect snapshots every instrument as cumulative data points.
func (m *Meter) Collect(now time.Time) []Metric {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Metric, 0, len(m.insts))
	for _, in := range m.insts {
		if len(in.order) == 0 {
			continue
		}
		mt := Metric{Name: in.name, Description: in.desc, Unit: in.unit, Bounds: in.bounds}
		for _, k := range in.order {
			s := in.series[k]
			if in.bounds != nil {
				mt.Histogram = append(mt.Histogram, HistogramPoint{Attrs: s.attrs, Start: m.start, Time: now,
					Count: s.count, Sum: s.sum, Buckets: append([]uint64(nil), s.buckets...)})
			} else {
				mt.Sum = append(mt.Sum, SumPoint{Attrs: s.attrs, Start: m.start, Time: now,
					Value: s.sum, IsInt: in.isInt, IntVal: s.isum})
			}
		}
		out = append(out, mt)
	}
	return out
}
