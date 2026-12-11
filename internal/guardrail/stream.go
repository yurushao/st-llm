package guardrail

import (
	"context"
	"math"
	"time"
	"unicode/utf8"
)

const (
	streamWindow     = 4096    // bytes of already-scanned text kept as left context for pii/regex guardrails
	streamHoldback   = 8       // a match must have this many bytes after it (or the stream must end) to be final
	streamScanBatch  = 16      // pii guardrails rescan the window every this many new bytes
	streamRegexBatch = 256     // regex guardrails rescan the window every this many new bytes
	streamHookEvery  = 2 << 10 // webhook guardrails are evaluated every this many new bytes
)

// StreamChecker scans streamed output incrementally with the output-stage guardrails of a Set.
//
//   - keyword guardrails run the automaton incrementally: O(len(delta)) per Feed, exact across chunk
//     boundaries (including deltas that split a multi-byte rune), reported the moment a keyword completes.
//   - pii and regex guardrails rescan a bounded tail window (the last streamWindow..2*streamWindow
//     bytes), so matches spanning chunk boundaries are found. A match is reported once it is followed
//     by streamHoldback bytes or the stream ends — "13812345678" must not be reported as a phone number
//     when the next delta turns it into a longer digit string. To keep the per-delta cost low the
//     window is rescanned every streamScanBatch new bytes (regex guardrails: streamRegexBatch), so a
//     match surfaces at most streamScanBatch+streamHoldback bytes (regex: streamRegexBatch+
//     streamHoldback) after it ends, or at Finish. Matches longer than the window may be missed.
//   - webhook guardrails receive the accumulated text (last 256 KiB) every streamHookEvery bytes and at
//     Finish.
//
// Nothing is masked in a stream: guardrails with action mask (and webhook "mask" answers) only report
// hits; see Set.NeedsOutputBuffering. Each match is reported once.
//
// Feed returns the verdict for what that delta newly revealed; Finish flushes what was held back and
// returns the cumulative verdict of the whole stream. Once blocked, every later call returns the
// blocking verdict. A StreamChecker is not safe for concurrent use.
type StreamChecker struct {
	ctx   context.Context
	total Verdict
	done  bool

	// keyword guardrails
	kws    []*streamKW
	carry  [utf8.UTFMax]byte // incomplete trailing rune of the previous delta
	ncarry int
	pos    int // absolute offset of the next byte handed to the keyword matchers

	// pii / regex guardrails
	wins      []*streamWin
	hasRegex  bool
	win       string // tail window (scanned text)
	pend      []byte // bytes received since the last scan
	base      int    // absolute offset of win[0]
	sinceRe   int    // bytes appended since the last regex scan
	spScratch []span

	// block_code_execution guardrails
	codes []*streamCode

	// report (optional)
	rec     *Recorder
	set     *Set
	started time.Time
	spent   time.Duration

	// webhook guardrails
	hooks     []*guard
	full      []byte // accumulated text for webhooks (bounded)
	sinceHook int

	// guardrails with decode (decode_check.go)
	dec      []*guard
	decFull  []byte
	sinceDec int
	decSeen  []Hit
}

type streamKW struct {
	g *guard
	m kwMatcher
}

type streamWin struct {
	g         *guard
	watermark int // absolute end offset of the last reported match
}

// NewStreamChecker starts a checker for one streamed response. It never returns nil; with no
// output-stage guardrails (or a nil Set) the checker is a no-op.
func (s *Set) NewStreamChecker(ctx context.Context) *StreamChecker {
	c := &StreamChecker{ctx: ctx}
	if s == nil {
		return c
	}
	for _, g := range s.out {
		if g.decode != 0 {
			c.dec = append(c.dec, g)
		}
		switch g.typ {
		case typKeyword:
			k := &streamKW{g: g}
			k.m.a = g.kw
			c.kws = append(c.kws, k)
		case typPII, typRegex:
			c.wins = append(c.wins, &streamWin{g: g})
			c.hasRegex = c.hasRegex || g.typ == typRegex
		case typWebhook, typRemote, typCustomCode:
			c.hooks = append(c.hooks, g)
		case typCodeExec:
			c.codes = append(c.codes, &streamCode{g: g})
		}
	}
	return c
}

// Report makes the checker tell rec, at Finish, what the output guardrails of s did. It returns c.
func (c *StreamChecker) Report(s *Set, rec *Recorder) *StreamChecker {
	if c != nil && rec != nil {
		c.rec, c.set, c.started = rec, s, time.Now()
	}
	return c
}

func (c *StreamChecker) feedCodes(delta string, final bool, v *Verdict) {
	for _, sc := range c.codes {
		if v.Blocked {
			return
		}
		lang := sc.feed(delta, final)
		if lang == "" {
			continue
		}
		v.addHit(Hit{Guardrail: sc.g.name, Category: codeCategory(lang)})
		if sc.g.action == actBlock {
			v.block(sc.g, stageOutput, codeCategory(lang), codeBlockMessage(lang))
		}
	}
}

// Feed scans one delta of the stream.
func (c *StreamChecker) Feed(delta string) Verdict {
	if c == nil {
		return Verdict{}
	}
	if c.total.Blocked {
		return c.blockedVerdict()
	}
	if c.done || delta == "" || (len(c.kws) == 0 && len(c.wins) == 0 && len(c.hooks) == 0 && len(c.codes) == 0 && len(c.dec) == 0) {
		return Verdict{}
	}
	var v Verdict
	if c.rec != nil {
		t0 := time.Now()
		defer func() { c.spent += time.Since(t0) }()
	}
	c.feedKeywords(delta, false, &v)
	if !v.Blocked && len(c.codes) > 0 {
		c.feedCodes(delta, false, &v)
	}
	if !v.Blocked && len(c.wins) > 0 {
		c.pend = append(c.pend, delta...)
		c.sinceRe += len(delta)
		if len(c.pend) >= streamScanBatch {
			c.scanWindow(false, &v)
		}
	}
	if !v.Blocked && len(c.hooks) > 0 {
		c.full = append(c.full, delta...)
		if len(c.full) > 2*webhookMaxText {
			c.full = append(c.full[:0], c.full[len(c.full)-webhookMaxText:]...)
		}
		if c.sinceHook += len(delta); c.sinceHook >= streamHookEvery {
			c.runHooks(&v)
		}
	}
	c.feedDecoded(delta, false, &v)
	c.absorb(&v)
	return v
}

// Finish flushes held-back matches, runs the final webhook evaluation and returns the cumulative
// verdict of the stream. Calling it again returns the same verdict.
func (c *StreamChecker) Finish() Verdict {
	if c == nil {
		return Verdict{}
	}
	if c.done || c.total.Blocked {
		c.done = true
		if c.rec != nil {
			c.rec.Stream(c.set, c.started, c.spent, &c.total)
			c.rec = nil
		}
		return c.snapshot()
	}
	c.done = true
	var v Verdict
	var t0 time.Time
	if c.rec != nil {
		t0 = time.Now()
	}
	c.feedKeywords("", true, &v)
	if !v.Blocked && len(c.codes) > 0 {
		c.feedCodes("", true, &v)
	}
	if !v.Blocked && len(c.wins) > 0 {
		c.scanWindow(true, &v)
	}
	if !v.Blocked && len(c.hooks) > 0 && c.sinceHook > 0 {
		c.runHooks(&v)
	}
	c.feedDecoded("", true, &v)
	c.absorb(&v)
	c.win, c.pend, c.full, c.decFull = "", nil, nil, nil
	if c.rec != nil {
		c.spent += time.Since(t0)
		c.rec.Stream(c.set, c.started, c.spent, &c.total)
		c.rec = nil
	}
	return c.snapshot()
}

func (c *StreamChecker) absorb(v *Verdict) {
	if v.Blocked && !c.total.Blocked {
		c.total.Blocked, c.total.Guardrail, c.total.Category, c.total.Message = true, v.Guardrail, v.Category, v.Message
	}
	for _, h := range v.Hits {
		c.total.addHit(h)
	}
}

func (c *StreamChecker) snapshot() Verdict {
	v := c.total
	v.Hits = append([]Hit(nil), c.total.Hits...)
	return v
}

func (c *StreamChecker) blockedVerdict() Verdict {
	return Verdict{Blocked: true, Guardrail: c.total.Guardrail, Category: c.total.Category, Message: c.total.Message}
}

// report records the matches of one guardrail and applies its action (block, or just hits).
func (c *StreamChecker) report(g *guard, text string, sp []span, v *Verdict) {
	for _, m := range sp {
		v.addHit(g.hit(text, m))
	}
	if g.action == actBlock && len(sp) > 0 && !v.Blocked {
		v.block(g, stageOutput, g.category(sp[0]), "")
	}
}

func (c *StreamChecker) feedKeywords(delta string, final bool, v *Verdict) {
	if len(c.kws) == 0 {
		return
	}
	data := delta
	if c.ncarry > 0 {
		data = string(c.carry[:c.ncarry]) + delta
		c.ncarry = 0
	}
	// Hold back an incomplete trailing rune until the next delta completes it.
	cut := len(data)
	if !final {
		for k := 1; k < utf8.UTFMax && k <= len(data); k++ {
			if b := data[len(data)-k]; utf8.RuneStart(b) {
				if !utf8.FullRuneInString(data[len(data)-k:]) {
					cut = len(data) - k
				}
				break
			}
		}
		c.ncarry = copy(c.carry[:], data[cut:])
	}
	chunk := data[:cut]
	if chunk == "" {
		return
	}
	for _, k := range c.kws {
		if v.Blocked {
			break
		}
		limit := maxHits
		if k.g.action == actBlock {
			limit = 1
		}
		sp := k.m.feed(chunk, c.pos, c.spScratch[:0], limit)
		c.spScratch = sp[:0]
		if len(sp) > maxHits {
			sp = sp[:maxHits]
		}
		if len(sp) > 0 {
			// Keyword hits do not need the text: Match is the block-list entry.
			c.report(k.g, "", sp, v)
		}
	}
	c.pos += len(chunk)
}

func (c *StreamChecker) scanWindow(final bool, v *Verdict) {
	c.win += string(c.pend)
	c.pend = c.pend[:0]
	limit := len(c.win) - streamHoldback
	if final {
		limit = len(c.win)
	}
	doRegex := final || c.sinceRe >= streamRegexBatch
	if limit > 0 {
		for _, w := range c.wins {
			if v.Blocked {
				break
			}
			if w.g.typ == typRegex && !doRegex {
				continue
			}
			sp := w.g.detect(c.win, c.spScratch[:0], math.MaxInt)
			c.spScratch = sp[:0]
			keep := sp[:0]
			for _, m := range sp {
				switch {
				case c.base+m.start < w.watermark: // already reported (or overlaps something reported)
				case c.base > 0 && m.start == 0: // left context was trimmed away: not trustworthy
				case m.end > limit: // may still grow or be invalidated by the next delta
				default:
					keep = append(keep, m)
					w.watermark = c.base + m.end
				}
			}
			c.report(w.g, c.win, keep, v)
		}
	}
	if doRegex {
		c.sinceRe = 0
	}
	// Trim only when every guardrail has scanned the current window.
	if (doRegex || !c.hasRegex) && len(c.win) > 2*streamWindow {
		cut := len(c.win) - streamWindow
		for cut < len(c.win) && !utf8.RuneStart(c.win[cut]) {
			cut++
		}
		c.win = string([]byte(c.win[cut:])) // copy so the old backing array can be freed
		c.base += cut
	}
}

func (c *StreamChecker) runHooks(v *Verdict) {
	c.sinceHook = 0
	text := string(c.full)
	for _, g := range c.hooks {
		if g.typ == typCustomCode {
			if _, blocked := g.runCustomCode(c.ctx, stageOutput, text, v, false); blocked {
				return
			}
			continue
		}
		if _, blocked := g.runExternal(c.ctx, stageOutput, text, v, false); blocked {
			return
		}
	}
}
