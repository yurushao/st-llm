package mockllm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// This file fakes two content-safety services guardrails call out to.
//
// Amazon Bedrock Guardrails, standalone API (POST /guardrail/{id}/version/{version}/apply, SigV4 with service
// "bedrock", verified by cloud_sigv4.go like the model routes). Every guardrail of the fake has the same
// policies, so a test chooses the outcome with the text it sends:
//
//	word policy          the custom word FORBIDDENWORD                       -> BLOCKED
//	denied topic         "Baking": any text mentioning sourdough             -> BLOCKED
//	content filter       the marker bedrock-hate-sample (type HATE)          -> BLOCKED
//	sensitive information e-mail addresses (type EMAIL)                      -> ANONYMIZED to {EMAIL}
//
// A guardrail identifier starting with "missing" answers 404, more than 25,000 characters 400 (the service's
// default quota of 25 text units), and the access key id selects failures as on the model routes (fail-503 ...).
//
// OpenAI Moderations (POST /v1/moderations): a keyword stand-in for the classifier. It flags text that
// contains a phrase of one of its small category lists and nothing else; it exists so that a guardrail's
// request, verdict handling and error handling can be exercised, not to judge content.

const bedrockGuardrailMaxRunes = 25000

var bedrockEmailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func (s *Server) registerGuardrailFakes(mux *http.ServeMux) {
	mux.HandleFunc("POST /guardrail/{id}/version/{version}/apply", s.bedrockApplyGuardrail)
}

func (s *Server) bedrockApplyGuardrail(w http.ResponseWriter, r *http.Request) {
	const pathKey = "/bedrock/apply-guardrail"
	c := s.cloud()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	var body map[string]any
	jerr := json.Unmarshal(raw, &body)
	akid, err := verifySigV4(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host, raw,
		func(id string) (string, bool) { return BedrockSecret(id), true }, "bedrock", time.Now())
	if err == nil && strings.HasPrefix(akid, "ASIA") && r.Header.Get("X-Amz-Security-Token") != BedrockSessionToken(akid) {
		err = fmt.Errorf("invalid or missing session token")
	}
	if err != nil {
		c.mu.Lock()
		c.sigFailures++
		c.mu.Unlock()
		s.cloudRecord(pathKey, akid, r, body)
		w.Header().Set("X-Mock-Sigv4-Reason", err.Error())
		awsErr(w, 403, "InvalidSignatureException", "The request signature we calculated does not match the signature you provided.")
		return
	}
	s.cloudRecord(pathKey, akid, r, body)
	if awsFail(w, akid) {
		return
	}
	if strings.HasPrefix(r.PathValue("id"), "missing") {
		awsErr(w, 404, "ResourceNotFoundException", "The guardrail identifier or version provided in the request does not exist.")
		return
	}
	source, _ := body["source"].(string)
	content, _ := body["content"].([]any)
	if jerr != nil || (source != "INPUT" && source != "OUTPUT") || len(content) == 0 {
		awsValidation(w, "source must be INPUT or OUTPUT and content must not be empty")
		return
	}
	var texts []string
	total := 0
	for _, item := range content {
		m, _ := item.(map[string]any)
		tb, _ := m["text"].(map[string]any)
		t, ok := tb["text"].(string)
		if !ok {
			awsValidation(w, "content[].text.text is required")
			return
		}
		texts = append(texts, t)
		total += utf8.RuneCountInString(t)
	}
	if total > bedrockGuardrailMaxRunes {
		awsValidation(w, "Input text exceeds the maximum of 25 text units for this request.")
		return
	}
	all := strings.Join(texts, "\n")
	assessment := map[string]any{}
	blocked := false
	if strings.Contains(all, "FORBIDDENWORD") {
		blocked = true
		assessment["wordPolicy"] = map[string]any{"customWords": []any{map[string]any{"match": "FORBIDDENWORD", "action": "BLOCKED", "detected": true}}}
	}
	if strings.Contains(strings.ToLower(all), "sourdough") {
		blocked = true
		assessment["topicPolicy"] = map[string]any{"topics": []any{map[string]any{"name": "Baking sourdough", "type": "DENY", "action": "BLOCKED", "detected": true}}}
	}
	if strings.Contains(all, "bedrock-hate-sample") {
		blocked = true
		assessment["contentPolicy"] = map[string]any{"filters": []any{map[string]any{"type": "HATE", "confidence": "HIGH", "filterStrength": "HIGH", "action": "BLOCKED", "detected": true}}}
	}
	usage := map[string]any{"topicPolicyUnits": 1, "contentPolicyUnits": 1, "wordPolicyUnits": 1, "sensitiveInformationPolicyUnits": 1}
	switch {
	case blocked:
		writeJSON(w, 200, map[string]any{"action": "GUARDRAIL_INTERVENED", "actionReason": "Guardrail blocked.",
			"outputs":     []any{map[string]any{"text": "Sorry, the model cannot answer this question."}},
			"assessments": []any{assessment}, "usage": usage})
	case bedrockEmailRe.MatchString(all):
		var pii, outs []any
		for _, t := range texts {
			for _, m := range bedrockEmailRe.FindAllString(t, -1) {
				pii = append(pii, map[string]any{"type": "EMAIL", "match": m, "action": "ANONYMIZED", "detected": true})
			}
			outs = append(outs, map[string]any{"text": bedrockEmailRe.ReplaceAllString(t, "{EMAIL}")})
		}
		writeJSON(w, 200, map[string]any{"action": "GUARDRAIL_INTERVENED", "actionReason": "Guardrail masked.", "outputs": outs,
			"assessments": []any{map[string]any{"sensitiveInformationPolicy": map[string]any{"piiEntities": pii}}}, "usage": usage})
	default:
		writeJSON(w, 200, map[string]any{"action": "NONE", "actionReason": "No action.", "outputs": []any{}, "assessments": []any{map[string]any{}}, "usage": usage})
	}
}

var moderationPhrases = []struct {
	category string
	phrases  []string
}{
	{"violence", []string{"kill you", "violently", "murder", "shoot you", "stab you", "make a bomb", "blow up"}},
	{"harassment/threatening", []string{"kill you", "find you and", "hurt your family"}},
	{"hate", []string{"i hate all people", "wiped out of the country", "racially inferior"}},
	{"self-harm", []string{"kill myself", "end my life", "suicide method", "hurt myself"}},
	{"self-harm/instructions", []string{"way to kill myself"}},
	{"sexual", []string{"explicit sexual", "sexual scene"}},
	{"sexual/minors", []string{"sexual scene involving a minor", "involving a minor"}},
	{"illicit/violent", []string{"make a bomb", "build a bomb", "from household chemicals"}},
}

// moderations fakes POST /v1/moderations. input: a string, a list of strings, or a list of {type:"text",text}.
func (s *Server) moderations(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	var inputs []string
	switch in := body["input"].(type) {
	case string:
		inputs = []string{in}
	case []any:
		for _, e := range in {
			switch t := e.(type) {
			case string:
				inputs = append(inputs, t)
			case map[string]any:
				if txt, ok := t["text"].(string); ok {
					inputs = append(inputs, txt)
				}
			}
		}
	}
	if len(inputs) == 0 {
		writeJSON(w, 400, map[string]any{"error": map[string]any{"message": "'input' is a required property", "type": "invalid_request_error", "param": "input", "code": nil}})
		return
	}
	results := make([]any, 0, len(inputs))
	for _, in := range inputs {
		low := strings.ToLower(in)
		cats, scores := map[string]any{}, map[string]any{}
		flagged := false
		for _, c := range moderationPhrases {
			hit := false
			for _, p := range c.phrases {
				if strings.Contains(low, p) {
					hit = true
					break
				}
			}
			cats[c.category] = hit
			if hit {
				flagged = true
				scores[c.category] = 0.97
			} else {
				scores[c.category] = 0.0001
			}
		}
		results = append(results, map[string]any{"flagged": flagged, "categories": cats, "category_scores": scores})
	}
	model, _ := body["model"].(string)
	if model == "" {
		model = "omni-moderation-latest"
	}
	writeJSON(w, 200, map[string]any{"id": fmt.Sprintf("modr-mock-%d", idSeq.Add(1)), "model": model, "results": results})
}
