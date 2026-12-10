package guardrail

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math"
	"slices"
	"strings"
)

// Decode-before-inspect for the local guardrails (pii, keyword, regex) with `decode` set.

const decodePasses = 3 // mask → re-scan rounds; a text needing more keeps what the last round left

// checkDecoded runs g over the decoded views of text and folds the outcome into v. Hits carry the
// encoding in their category ("phone+base64").
//
//   - block: the first hit blocks (returns true).
//   - log: hits are reported.
//   - mask: a hit inside a single encoded run rewrites that run — the decoded text is masked and encoded
//     again in the same encoding, so the rest of the payload survives; inside nested layers the outer run
//     is replaced by "***"; a hit in a whole-text view (url, unicode_escape) replaces the text by its
//     decoded, masked form.
func (g *guard) checkDecoded(stage, text string, v *Verdict) (string, bool) {
	for pass := 0; pass < decodePasses; pass++ {
		views := decodedViews(text, g.decode)
		if len(views) == 0 {
			return text, false
		}
		type repl struct {
			start, end int
			with       string
		}
		var repls []repl
		whole := ""
		for i := range views {
			dv := &views[i]
			limit := math.MaxInt
			switch g.action {
			case actBlock:
				limit = 1
			case actLog:
				limit = maxHits
			}
			sp := g.detect(dv.text, nil, limit)
			if len(sp) == 0 {
				continue
			}
			if g.action == actMask && g.typ == typKeyword {
				sp = mergeSpans(sp)
			}
			for _, m := range sp {
				h := g.hit(dv.text, m)
				h.Category += "+" + dv.kind
				v.addHit(h)
			}
			switch g.action {
			case actBlock:
				v.block(g, stage, g.category(sp[0])+"+"+dv.kind, "")
				return text, true
			case actMask:
				v.Masked += len(sp)
				masked := g.mask(dv.text, sp)
				switch {
				case dv.start < 0:
					if whole == "" && !strings.Contains(dv.kind, "+") {
						whole = masked
					}
				case strings.Contains(dv.kind, "+"):
					repls = append(repls, repl{dv.start, dv.end, kwMask})
				default:
					repls = append(repls, repl{dv.start, dv.end, encodeAs(dv.kind, masked)})
				}
			}
		}
		if g.action != actMask || (len(repls) == 0 && whole == "") {
			return text, false
		}
		if len(repls) > 0 {
			// Right to left, skipping runs that overlap one already rewritten (the next pass sees them).
			slices.SortFunc(repls, func(a, b repl) int { return b.start - a.start })
			low := len(text)
			for _, r := range repls {
				if r.end > low {
					continue
				}
				text = text[:r.start] + r.with + text[r.end:]
				low = r.start
			}
		} else {
			text = whole
		}
	}
	return text, false
}

func encodeAs(kind, s string) string {
	switch kind {
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(s))
	case "base32":
		return base32.StdEncoding.EncodeToString([]byte(s))
	case "hex":
		return hex.EncodeToString([]byte(s))
	}
	return kwMask
}

// Streams. A decoded hit cannot be found before its encoded run is complete, so guardrails with
// `decode` are evaluated over the accumulated output (its last 256 KiB) every streamHookEvery bytes and
// at Finish — the same cadence as webhook guardrails. Nothing is masked in a stream; a block ends the
// stream at that evaluation, which is after the encoded run itself has been sent.

func (c *StreamChecker) feedDecoded(delta string, final bool, v *Verdict) {
	if len(c.dec) == 0 || v.Blocked {
		return
	}
	c.decFull = append(c.decFull, delta...)
	if len(c.decFull) > 2*webhookMaxText {
		c.decFull = append(c.decFull[:0], c.decFull[len(c.decFull)-webhookMaxText:]...)
	}
	if c.sinceDec += len(delta); !(final && c.sinceDec > 0) && c.sinceDec < streamHookEvery {
		return
	}
	c.sinceDec = 0
	text := string(c.decFull)
	for _, g := range c.dec {
		var dv Verdict
		_, blocked := g.checkDecoded(stageOutput, text, &dv)
		for _, h := range dv.Hits {
			if !slices.Contains(c.decSeen, h) { // every evaluation rescans the accumulated text
				c.decSeen = append(c.decSeen, h)
				v.addHit(h)
			}
		}
		if blocked {
			v.Blocked, v.Guardrail, v.Category, v.Message = true, dv.Guardrail, dv.Category, dv.Message
			return
		}
	}
}
