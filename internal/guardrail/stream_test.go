package guardrail

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"

	"stllm/internal/config"
)

// feedChunks feeds text in chunks whose byte sizes cycle through sizes (rune boundaries are ignored
// on purpose) and returns the per-Feed verdicts merged, plus the Finish verdict.
func feedChunks(c *StreamChecker, text string, sizes ...int) (fed Verdict, fin Verdict) {
	var vs []Verdict
	for i := 0; len(text) > 0; i++ {
		n := min(sizes[i%len(sizes)], len(text))
		vs = append(vs, c.Feed(text[:n]))
		text = text[n:]
	}
	fin = c.Finish()
	return MergeVerdicts(vs...), fin
}

func outCfg(c config.Guardrail) config.Guardrail {
	c.Stage = "output"
	return c
}

func TestStreamKeywordAcrossChunks(t *testing.T) {
	e := mustEngine(t, outCfg(kwCfg("block", "敏感词", "BadWord")))
	texts := []string{
		"模型的回答里出现了敏感词，后面还有很多内容。",
		"模型的回答里出现了敏 感＊词，后面还有很多内容。",
		"prefix ｂａｄｗｏｒｄ suffix",
		"零宽敏\u200b感\u200d词结尾",
	}
	for _, text := range texts {
		for _, sizes := range [][]int{{1}, {2}, {3}, {1, 2, 3}, {3, 1}, {7}, {1000}} {
			c := e.Select(nil).NewStreamChecker(bg)
			fed, fin := feedChunks(c, text, sizes...)
			if !fed.Blocked || !fin.Blocked || fin.Guardrail != "kw" || fin.Category != "keyword" || len(fin.Hits) != 1 || len(fed.Hits) != 1 {
				t.Errorf("%q sizes %v: fed %+v fin %+v", text, sizes, fed, fin)
			}
			if !strings.HasPrefix(fin.Message, "模型输出") {
				t.Errorf("message %q", fin.Message)
			}
			// After a block every call keeps reporting the block, without new hits.
			if v := c.Feed("更多"); !v.Blocked || len(v.Hits) != 0 {
				t.Errorf("feed after block: %+v", v)
			}
			if v := c.Finish(); !v.Blocked || len(v.Hits) != 1 {
				t.Errorf("finish after block: %+v", v)
			}
		}
	}
	// The block is raised by the very delta that completes the keyword.
	c := e.Select(nil).NewStreamChecker(bg)
	word := "敏感词"
	for i := 0; i < len(word); i++ {
		v := c.Feed(word[i : i+1])
		if v.Blocked != (i == len(word)-1) {
			t.Fatalf("byte %d: blocked=%v", i, v.Blocked)
		}
	}
	// Clean streams stay clean; a rune split across deltas must not create or lose matches.
	for _, text := range []string{"完全正常的内容 normal content 敏感、词语 bad word", "敏感", ""} {
		_, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), text, 1, 2, 3)
		if fin.Blocked || len(fin.Hits) != 0 {
			t.Errorf("clean %q: %+v", text, fin)
		}
	}
}

func TestStreamPhoneAcrossChunksNoDoubleReport(t *testing.T) {
	for _, act := range []string{"block", "log", "mask"} {
		e := mustEngine(t, outCfg(piiCfg(act)))
		for _, text := range []string{
			"请拨打客服电话13812345678联系我们，谢谢您的支持。",
			"电话13812345678", // match at the very end: only Finish can confirm it
			"13812345678",
			"号码：+86 138-1234-5678。" + strings.Repeat("后续内容很长", 50),
		} {
			for _, sizes := range [][]int{{1}, {2}, {3}, {1, 3, 2}, {5}, {4096}} {
				c := e.Select(nil).NewStreamChecker(bg)
				fed, fin := feedChunks(c, text, sizes...)
				id := fmt.Sprintf("%s %q %v", act, text, sizes)
				if len(fin.Hits) != 1 || fin.Hits[0].Category != "phone" || !strings.Contains(fin.Hits[0].Match, "138****5678") {
					t.Errorf("%s: hits %+v", id, fin.Hits)
				}
				if len(fed.Hits) > 1 {
					t.Errorf("%s: double report in Feed: %+v", id, fed.Hits)
				}
				if fin.Blocked != (act == "block") || fin.Masked != 0 {
					t.Errorf("%s: %+v", id, fin)
				}
			}
		}
	}
}

func TestStreamHoldbackAvoidsPrematureMatch(t *testing.T) {
	e := mustEngine(t, outCfg(piiCfg("block")))
	// 11 digits that look like a phone number until more digits arrive.
	c := e.Select(nil).NewStreamChecker(bg)
	for _, d := range []string{"订单", "138", "1234", "5678", "9", "0123 已发货，请注意查收快递。"} {
		if v := c.Feed(d); v.Blocked {
			t.Fatalf("premature block after %q", d)
		}
	}
	if v := c.Finish(); v.Blocked || len(v.Hits) != 0 {
		t.Fatalf("order number reported: %+v", v)
	}
	// A real number is reported during the stream once enough context follows, before Finish.
	c = e.Select(nil).NewStreamChecker(bg)
	blockedAt := -1
	deltas := []string{"电话", "13812", "345678", "，", "欢迎", "来电", "咨询"}
	for i, d := range deltas {
		if c.Feed(d).Blocked && blockedAt < 0 {
			blockedAt = i
		}
	}
	if blockedAt < 0 {
		t.Fatalf("not blocked mid-stream")
	}
}

func TestStreamLongStreamWindowing(t *testing.T) {
	id := "11010519491231002X"
	card := "4111 1111 1111 1111"
	filler := strings.Repeat("这是一段很长的普通输出内容，without any sensitive data 0123456789。", 80) // ≈ 6 KiB
	text := filler + "手机13812345678。" + filler + id + "，" + filler + card + "。" + filler + "再次13812345678结束"
	e := mustEngine(t, outCfg(piiCfg("log")), outCfg(regexCfg("log", "emp", `EMP-\d{6}`)))
	for _, sizes := range [][]int{{1, 2, 3}, {17}, {300}, {5000}} {
		_, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), text+" EMP-123456 尾", sizes...)
		var got []string
		for _, h := range fin.Hits {
			got = append(got, h.Category+"="+h.Match)
		}
		want := "[phone=138****5678 id_card=110105********002X bank_card=4111 **** **** 1111 phone=138****5678 emp=EM***56]"
		if fmt.Sprint(got) != want {
			t.Errorf("sizes %v:\n got %v\nwant %s", sizes, got, want)
		}
	}
	// The whole-text check agrees with the stream on what is in there.
	_, v := e.Select(nil).CheckOutput(bg, text)
	if len(v.Hits) != 4 {
		t.Errorf("whole-text hits: %d", len(v.Hits))
	}
	// A digit string longer than the window must not produce a match from its tail.
	long := strings.Repeat("7", 3*streamWindow) + "13812345678" + strings.Repeat("7", 3*streamWindow)
	if _, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), long, 3); len(fin.Hits) != 0 {
		t.Errorf("match inside a long digit run: %+v", fin.Hits)
	}
}

func TestStreamRegexAcrossChunks(t *testing.T) {
	e := mustEngine(t, outCfg(regexCfg("block", "emp", `EMP-\d{6}`)))
	text := strings.Repeat("内容 content ", 40) + "工号EMP-123456已登记" + strings.Repeat("。后续", 200)
	for _, sizes := range [][]int{{1}, {1, 2, 3}, {64}, {10000}} {
		fed, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), text, sizes...)
		if !fin.Blocked || fin.Category != "emp" || len(fin.Hits) != 1 || len(fed.Hits) > 1 {
			t.Errorf("sizes %v: fed %+v fin %+v", sizes, fed, fin)
		}
	}
	_, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), "EMP-12345 EMP-ABCDEF", 2)
	if fin.Blocked || len(fin.Hits) != 0 {
		t.Errorf("false positive: %+v", fin)
	}
}

func TestStreamWebhook(t *testing.T) {
	hs := newHookServer(t, func(w http.ResponseWriter, req webhookRequest) {
		act := "allow"
		if strings.Contains(req.Text, "FORBIDDEN") {
			act = "block"
		} else if strings.Contains(req.Text, "MASKME") {
			act = "mask"
		}
		json.NewEncoder(w).Encode(map[string]any{"action": act, "text": "x", "category": "hookcat"})
	})
	e := mustEngine(t, outCfg(hookCfg(hs.URL, "block", false)))

	// Short clean stream: exactly one call, at Finish, with the full text and the output stage.
	c := e.Select(nil).NewStreamChecker(bg)
	_, fin := feedChunks(c, "short and clean 输出", 3)
	if fin.Blocked || hs.calls.Load() != 1 {
		t.Fatalf("short stream: %+v calls=%d", fin, hs.calls.Load())
	}
	if req := hs.lastReq.Load().(webhookRequest); req.Stage != "output" || req.Text != "short and clean 输出" {
		t.Errorf("request %+v", req)
	}
	c.Finish()
	if hs.calls.Load() != 1 {
		t.Error("second Finish called the webhook again")
	}

	// Long stream: evaluated every 2 KiB with the accumulated text, plus once at Finish.
	hs.calls.Store(0)
	text := strings.Repeat("0123456789", 500) // 5000 bytes
	_, fin = feedChunks(e.Select(nil).NewStreamChecker(bg), text, 100)
	if fin.Blocked || hs.calls.Load() != 3 {
		t.Errorf("long stream: calls=%d", hs.calls.Load())
	}
	if req := hs.lastReq.Load().(webhookRequest); req.Text != text {
		t.Errorf("final call must carry the accumulated text (len %d)", len(req.Text))
	}

	// Block mid-stream: the stream stops being evaluated afterwards.
	hs.calls.Store(0)
	c = e.Select(nil).NewStreamChecker(bg)
	blockedAt := -1
	for i := 0; i < 60; i++ {
		d := strings.Repeat("a", 100)
		if i == 5 {
			d = "FORBIDDEN" + d
		}
		if v := c.Feed(d); v.Blocked && blockedAt < 0 {
			blockedAt = i
			if v.Guardrail != "hook" || v.Category != "hookcat" || len(v.Hits) != 1 {
				t.Errorf("block verdict: %+v", v)
			}
		}
	}
	if blockedAt < 0 || blockedAt > 21 || hs.calls.Load() != 1 {
		t.Errorf("mid-stream block: at=%d calls=%d", blockedAt, hs.calls.Load())
	}
	if fin = c.Finish(); !fin.Blocked || len(fin.Hits) != 1 || hs.calls.Load() != 1 {
		t.Errorf("finish after webhook block: %+v", fin)
	}

	// A "mask" answer cannot be applied to a stream: reported as a hit only.
	_, fin = feedChunks(e.Select(nil).NewStreamChecker(bg), "please MASKME", 4)
	if fin.Blocked || fin.Masked != 0 || len(fin.Hits) != 1 || fin.Hits[0].Category != "hookcat" {
		t.Errorf("stream mask: %+v", fin)
	}

	// Failure handling in streams follows fail_open.
	hs.Close()
	if _, fin = feedChunks(e.Select(nil).NewStreamChecker(bg), "text", 2); !fin.Blocked || fin.Category != "webhook_error" || !strings.Contains(fin.Message, "响应已被拦截") {
		t.Errorf("stream fail-closed: %+v", fin)
	}
	open := mustEngine(t, outCfg(hookCfg(hs.URL, "block", true)))
	if _, fin = feedChunks(open.Select(nil).NewStreamChecker(bg), "text", 2); fin.Blocked {
		t.Errorf("stream fail-open: %+v", fin)
	}
}

func TestStreamIgnoresInputOnlyGuardrails(t *testing.T) {
	in := kwCfg("block", "敏感词")
	in.Stage = "input"
	c := mustEngine(t, in).Select(nil).NewStreamChecker(bg)
	if _, fin := feedChunks(c, "输出里的敏感词", 2); fin.Blocked || len(fin.Hits) != 0 {
		t.Errorf("input-only guardrail ran on output: %+v", fin)
	}
}

func TestStreamMatchesWholeTextCheck(t *testing.T) {
	// For block/log guardrails the stream must find exactly what CheckOutput finds.
	e := mustEngine(t,
		outCfg(kwCfg2("kw", "log", "敏感词", "机密", "secret")),
		outCfg(piiCfg("log", entityNames[:]...)),
	)
	texts := []string{
		"手机13812345678，邮箱zhangsan@example.com；机密文件，IP 10.1.2.3，车牌京A12345，护照E12345678。",
		"Top SECRET: sk-proj-AbCdEfGhIjKlMnOpQrStUvWx 与 91350100M000100Y43 以及 敏 感 词。",
		"没有任何问题的输出 nothing to see here 1234567890。",
		"11010519491231002X4111111111111111 13812345678@qq.com",
	}
	for _, text := range texts {
		_, whole := e.Select(nil).CheckOutput(bg, text)
		for _, sizes := range [][]int{{1}, {2, 3}, {11}, {1 << 20}} {
			_, fin := feedChunks(e.Select(nil).NewStreamChecker(bg), text, sizes...)
			// Stream hits are ordered by detection time, whole-text hits by guardrail: compare as sets.
			if sortedHits(fin.Hits) != sortedHits(whole.Hits) {
				t.Errorf("%q sizes %v:\n stream %v\n  whole %v", text, sizes, fin.Hits, whole.Hits)
			}
		}
	}
}

func sortedHits(hs []Hit) string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = fmt.Sprint(h)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}
