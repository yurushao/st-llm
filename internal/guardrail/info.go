package guardrail

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Recorder collects what each guardrail did during one request: which ran, in which mode, how long it
// took, whether it intervened, how many entities it masked. It never holds matched text — only names,
// categories and counts — so its report can be returned to the caller and written to the spend log.
// A Recorder belongs to one request and is not safe for concurrent use. A nil *Recorder records nothing.
type Recorder struct {
	runs []Run
}

// Guardrail outcome, in LiteLLM's vocabulary (StandardLoggingGuardrailInformation.guardrail_status).
const (
	StatusSuccess    = "success"                     // ran, did not block
	StatusIntervened = "guardrail_intervened"        // blocked the request / response
	StatusFailed     = "guardrail_failed_to_respond" // an external service could not be reached
)

// LiteLLM's names for the two stages.
const (
	ModePreCall  = "pre_call"
	ModePostCall = "post_call"
)

// Run is one guardrail in one mode of one request.
type Run struct {
	Name     string
	Provider string // the guardrail type
	Mode     string // pre_call | post_call
	Status   string
	Start    time.Time
	Duration time.Duration
	// Masked counts replacements by category (entity type, "keyword", pattern name).
	Masked map[string]int
	// Detected counts detections by category, whatever the action (block, mask, log).
	Detected map[string]int
	Action   string // block | mask | log | rewrite
}

func modeOf(stage string) string {
	if stage == stageOutput {
		return ModePostCall
	}
	return ModePreCall
}

func (g *guard) actionName() string {
	if g.typ == typToolPerm {
		if g.tp.rewrite {
			return "rewrite"
		}
		return "block"
	}
	switch g.action {
	case actMask:
		return "mask"
	case actLog:
		return "log"
	}
	return "block"
}

func (r *Recorder) run(g *guard, mode string, t0 time.Time) *Run {
	for i := range r.runs {
		if r.runs[i].Name == g.name && r.runs[i].Mode == mode {
			return &r.runs[i]
		}
	}
	r.runs = append(r.runs, Run{Name: g.name, Provider: g.kind, Mode: mode, Status: StatusSuccess, Start: t0, Action: g.actionName()})
	return &r.runs[len(r.runs)-1]
}

func bump(m *map[string]int, k string, n int) {
	if *m == nil {
		*m = map[string]int{}
	}
	(*m)[k] += n
}

// local records one pass of a pii / keyword / regex guardrail over a text.
func (r *Recorder) local(g *guard, stage string, t0 time.Time, sp []span) {
	run := r.run(g, modeOf(stage), t0)
	run.Duration += time.Since(t0)
	for _, m := range sp {
		c := g.category(m)
		bump(&run.Detected, c, 1)
		if g.action == actMask {
			bump(&run.Masked, c, 1)
		}
	}
	if g.action == actBlock && len(sp) > 0 {
		run.Status = StatusIntervened
	}
}

// external records one pass of a webhook / provider / code-execution guardrail.
func (r *Recorder) external(g *guard, stage string, t0 time.Time, blocked bool, hits []Hit, masked int) {
	run := r.run(g, modeOf(stage), t0)
	run.Duration += time.Since(t0)
	failed := false
	for _, h := range hits {
		if h.Guardrail != g.name {
			continue
		}
		bump(&run.Detected, h.Category, 1)
		failed = failed || strings.HasSuffix(h.Category, "_error")
	}
	if masked > 0 {
		bump(&run.Masked, g.kind, masked)
	}
	switch {
	case failed:
		run.Status = StatusFailed
	case blocked:
		run.Status = StatusIntervened
	}
}

// Tools records a tool_permission evaluation: every guardrail in applied ran; those that refused a tool
// intervened.
func (r *Recorder) Tools(s *Set, mode string, t0 time.Time, v *ToolVerdict) {
	if r == nil || s == nil || len(v.Applied) == 0 {
		return
	}
	d := time.Since(t0)
	for _, name := range v.Applied {
		var g *guard
		for _, list := range [][]*guard{s.toolIn, s.toolOut} {
			for _, c := range list {
				if c.name == name {
					g = c
				}
			}
		}
		if g == nil {
			continue
		}
		run := r.run(g, mode, t0)
		run.Duration += d
		for _, den := range v.Denied {
			if den.Guardrail == g.name {
				run.Status = StatusIntervened
				bump(&run.Detected, "tool_denied", 1)
			}
		}
	}
}

// ExpectOutput notes, before a stream starts, the output guardrails that will inspect it, so that they can
// be named in the response headers. Their entries are completed when the stream ends.
func (r *Recorder) ExpectOutput(s *Set) {
	if r == nil || s == nil {
		return
	}
	now := time.Now()
	for _, g := range s.out {
		r.run(g, ModePostCall, now)
	}
	for _, g := range s.toolOut {
		r.run(g, ModePostCall, now)
	}
}

// Stream records the output guardrails of a streamed response once it is over.
func (r *Recorder) Stream(s *Set, t0 time.Time, spent time.Duration, v *Verdict) {
	if r == nil || s == nil {
		return
	}
	for _, g := range s.out {
		run := r.run(g, ModePostCall, t0)
		run.Duration += spent
		for _, h := range v.Hits {
			if h.Guardrail == g.name {
				bump(&run.Detected, h.Category, 1)
			}
		}
		if v.Blocked && v.Guardrail == g.name {
			run.Status = StatusIntervened
		}
	}
}

// Runs returns what was recorded, in the order the guardrails first ran.
func (r *Recorder) Runs() []Run {
	if r == nil {
		return nil
	}
	return r.runs
}

// Applied lists the names of the guardrails that ran, each once.
func (r *Recorder) Applied() []string {
	if r == nil {
		return nil
	}
	var out []string
next:
	for i := range r.runs {
		for _, n := range out {
			if n == r.runs[i].Name {
				continue next
			}
		}
		out = append(out, r.runs[i].Name)
	}
	return out
}

// Information renders the runs in the shape of LiteLLM's guardrail_information entries. Categories are
// reported by name and count only.
func (r *Recorder) Information() []map[string]any {
	if r == nil {
		return nil
	}
	out := make([]map[string]any, 0, len(r.runs))
	for i := range r.runs {
		run := &r.runs[i]
		start := float64(run.Start.UnixNano()) / 1e9
		dur := run.Duration.Seconds()
		e := map[string]any{
			"guardrail_name": run.Name, "guardrail_provider": run.Provider, "guardrail_mode": run.Mode,
			"guardrail_status": run.Status, "start_time": start, "end_time": start + dur, "duration": dur,
			"guardrail_action": run.Action,
		}
		if len(run.Masked) > 0 {
			e["masked_entity_count"] = run.Masked
		}
		if len(run.Detected) > 0 {
			cats := make([]string, 0, len(run.Detected))
			for c := range run.Detected {
				cats = append(cats, c)
			}
			sort.Strings(cats)
			dets := make([]map[string]any, 0, len(cats))
			for _, c := range cats {
				dets = append(dets, map[string]any{"category": c, "count": run.Detected[c]})
			}
			e["guardrail_response"] = dets
		}
		out = append(out, e)
	}
	return out
}

// AppendJSON appends the report as a JSON array, in the shape Information describes, without building the
// intermediate maps (it is written for every request that ran a guardrail).
func (r *Recorder) AppendJSON(dst []byte) []byte {
	dst = append(dst, '[')
	if r != nil {
		for i := range r.runs {
			run := &r.runs[i]
			if i > 0 {
				dst = append(dst, ',')
			}
			start := float64(run.Start.UnixNano()) / 1e9
			dur := run.Duration.Seconds()
			dst = append(dst, `{"guardrail_name":`...)
			dst = appendJSONString(dst, run.Name)
			dst = append(dst, `,"guardrail_provider":`...)
			dst = appendJSONString(dst, run.Provider)
			dst = append(dst, `,"guardrail_mode":"`...)
			dst = append(dst, run.Mode...)
			dst = append(dst, `","guardrail_status":"`...)
			dst = append(dst, run.Status...)
			dst = append(dst, `","guardrail_action":"`...)
			dst = append(dst, run.Action...)
			dst = append(dst, `","start_time":`...)
			dst = strconv.AppendFloat(dst, start, 'f', 6, 64)
			dst = append(dst, `,"end_time":`...)
			dst = strconv.AppendFloat(dst, start+dur, 'f', 6, 64)
			dst = append(dst, `,"duration":`...)
			dst = strconv.AppendFloat(dst, dur, 'g', -1, 64)
			if len(run.Masked) > 0 {
				dst = append(dst, `,"masked_entity_count":{`...)
				for j, c := range sortedCounts(run.Masked) {
					if j > 0 {
						dst = append(dst, ',')
					}
					dst = appendJSONString(dst, c)
					dst = append(dst, ':')
					dst = strconv.AppendInt(dst, int64(run.Masked[c]), 10)
				}
				dst = append(dst, '}')
			}
			if len(run.Detected) > 0 {
				dst = append(dst, `,"guardrail_response":[`...)
				for j, c := range sortedCounts(run.Detected) {
					if j > 0 {
						dst = append(dst, ',')
					}
					dst = append(dst, `{"category":`...)
					dst = appendJSONString(dst, c)
					dst = append(dst, `,"count":`...)
					dst = strconv.AppendInt(dst, int64(run.Detected[c]), 10)
					dst = append(dst, '}')
				}
				dst = append(dst, ']')
			}
			dst = append(dst, '}')
		}
	}
	return append(dst, ']')
}

func sortedCounts(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func appendJSONString(dst []byte, s string) []byte {
	b, err := json.Marshal(s)
	if err != nil {
		return append(dst, `""`...)
	}
	return append(dst, b...)
}
