package convert

import (
	"encoding/json"
	"errors"
	"io"
	"testing"

	"stllm/internal/core"
)

type vendorSliceStream struct {
	evs []core.StreamEvent
	i   int
}

func (s *vendorSliceStream) Recv() (core.StreamEvent, error) {
	if s.i >= len(s.evs) {
		return core.StreamEvent{}, io.EOF
	}
	s.i++
	return s.evs[s.i-1], nil
}
func (s *vendorSliceStream) Close() error { return nil }

// drain reads a converted stream to its end: every event must be a well-formed chunk, and the stream must end.
func vendorDrain(t *testing.T, s core.Stream) {
	t.Helper()
	for n := 0; n < 10000; n++ {
		ev, err := s.Recv()
		if err != nil {
			var ce *core.Error
			if err != io.EOF && !errors.As(err, &ce) {
				t.Fatalf("unexpected error type %T: %v", err, err)
			}
			return
		}
		if !json.Valid(ev.Data) {
			t.Fatalf("invalid chunk: %s", ev.Data)
		}
	}
	t.Fatal("stream did not end")
}

func FuzzNormalizeRerankResponse(f *testing.F) {
	f.Add([]byte(`{"results":[{"index":1,"relevance_score":0.9},{"index":0,"relevance_score":0.1}],"meta":{"billed_units":{"search_units":1}}}`), 2, true)
	f.Add([]byte(`{"data":[{"index":0,"relevance_score":0.5,"document":"x"}],"usage":{"total_tokens":8}}`), 0, false)
	f.Add([]byte(`{"output":{"results":[{"index":0,"relevance_score":0.5,"document":{"text":"x"}}]},"usage":{"total_tokens":3},"request_id":"r"}`), 1, true)
	f.Add([]byte(`[{"index":0,"score":0.25},{"index":1,"score":0.75}]`), 1, false)
	f.Add([]byte(`{"results":[{"index":99,"relevance_score":1}],"tokens":{"input_tokens":5}}`), 0, false)
	f.Fuzz(func(t *testing.T, resp []byte, topN int, ret bool) {
		req := &RerankRequest{Query: "q", Documents: []string{"a", "b", "c"}, ReturnDocuments: ret}
		if topN > 0 && topN <= 3 {
			req.TopN = topN
		}
		out, err := NormalizeRerankResponse(resp, req, "m")
		if err != nil {
			return
		}
		var doc struct {
			Results []struct {
				Index          int      `json:"index"`
				RelevanceScore *float64 `json:"relevance_score"`
				Document       *struct {
					Text string `json:"text"`
				} `json:"document"`
			} `json:"results"`
		}
		if jerr := json.Unmarshal(out, &doc); jerr != nil {
			t.Fatalf("normalised output is not JSON: %v", jerr)
		}
		if req.TopN > 0 && len(doc.Results) > req.TopN {
			t.Fatalf("top_n not applied: %d", len(doc.Results))
		}
		seen := map[int]bool{}
		for i, r := range doc.Results {
			if r.Index < 0 || r.Index >= 3 || seen[r.Index] || r.RelevanceScore == nil {
				t.Fatalf("bad result %+v", r)
			}
			seen[r.Index] = true
			if i > 0 && *doc.Results[i-1].RelevanceScore < *r.RelevanceScore {
				t.Fatal("results not sorted")
			}
			if ret != (r.Document != nil) || (ret && r.Document.Text != req.Documents[r.Index]) {
				t.Fatalf("document attachment wrong: %+v", r)
			}
		}
		_, _ = RerankUsage(out)
	})
}

func FuzzVendorStreams(f *testing.F) {
	f.Add([]byte(`{"type":"content-delta","index":0,"delta":{"message":{"content":{"text":"hi"}}}}`), []byte(`{"type":"message-end","delta":{"finish_reason":"COMPLETE","usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}}`))
	f.Add([]byte(`{"output":{"choices":[{"message":{"content":"a","role":"assistant"},"finish_reason":"null"}]},"usage":{"input_tokens":1,"output_tokens":1}}`), []byte(`{"output":{"choices":[{"message":{"content":""},"finish_reason":"stop"}]},"request_id":"r"}`))
	f.Add([]byte(`{"id":"x","choices":[{"delta":{"content":"a","tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"{"}}]}}]}`), []byte(`{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		evs := []core.StreamEvent{{Data: a}, {Event: "result", Data: b}}
		vendorDrain(t, CohereToOpenAIStream(&vendorSliceStream{evs: evs}, "m", true))
		vendorDrain(t, DashScopeToOpenAIStream(&vendorSliceStream{evs: evs}, "m", true))
		vendorDrain(t, WatsonxToOpenAIStream(&vendorSliceStream{evs: evs}, "m", true))
		// Non-stream converters on the same bytes must not panic either.
		_, _ = CohereToOpenAIChat(a, "m")
		_, _ = DashScopeToOpenAI(a, "m")
		_, _ = WatsonxToOpenAIChat(a, "m")
		_, _ = CohereEmbedResponse(a, "m", true)
		_, _ = DashScopeEmbedResponse(a, "m", false)
		_, _ = WatsonxEmbedResponse(a, "m", false)
		_, _ = TGIToOpenAI(a, "m")
		_, _ = PassOpenAIChat(a, "m")
		if p, err := ParseReplicatePrediction(a); err == nil {
			_, _ = p.ToOpenAI("m")
		}
	})
}

func FuzzVendorRequests(f *testing.F) {
	f.Add([]byte(`{"messages":[{"role":"system","content":"s"},{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"https://x/y.png"}}]}],"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"required","stop":["a"],"max_tokens":5}`))
	f.Add([]byte(`{"query":"q","documents":["a",{"text":"b"},{"title":"c"}],"top_n":2,"return_documents":true,"rank_fields":["title"]}`))
	f.Add([]byte(`{"input":["a","b"],"dimensions":8}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		body, err := decodeObject(raw)
		if err != nil {
			return
		}
		for _, stream := range []bool{false, true} {
			if out, cerr := OpenAIToCohereChat(body, "m", stream); cerr == nil && !json.Valid(toJSON(out)) {
				t.Fatal("cohere request not JSON")
			}
			if out, _, derr := OpenAIToDashScope(body, "m", stream); derr == nil && !json.Valid(toJSON(out)) {
				t.Fatal("dashscope request not JSON")
			}
		}
		_, _ = OpenAIToWatsonxChat(body, "m")
		_, _ = OpenAIToReplicateInput(body)
		_, _ = OpenAIToTGI(body)
		_, _ = OpenAIToCohereEmbed(body, "m")
		_, _ = OpenAIToDashScopeEmbed(body, "m")
		_, _ = OpenAIToWatsonxEmbed(body, "m")
		if req, rerr := ParseRerankRequest(body); rerr == nil {
			for _, d := range RerankDialects {
				if out, berr := BuildRerankRequest(d, req, "m"); berr != nil || !json.Valid(out) {
					t.Fatalf("dialect %s: %v", d, berr)
				}
			}
		}
	})
}
