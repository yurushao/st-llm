package rulelang

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Programs below are verbatim LiteLLM custom code: the UI templates
// (ui/litellm-dashboard/.../custom_code/custom_code_catalog.ts), the examples in the docstrings of
// custom_code_guardrail.py and RESPONSE_REJECTION_GUARDRAIL_CODE (response_rejection_code.py).

const blockOnlyProgram = `def apply_guardrail(inputs, request_data, input_type):
    return block("This model is not currently available. Please contact support if you think this is a mistake.")
`

const rejectionProgram = `
def apply_guardrail(inputs, request_data, input_type):
    """Block responses that indicate the model rejected the user request."""
    if input_type != "response":
        return allow()

    texts = inputs.get("texts") or []
    # All lowercase for case-insensitive matching (text is lowercased before check)
    rejection_phrases = [
        "that's not something i can help with",
        "that is not something i can help with",
        "i can't help with that",
        "i cannot help with that",
        "i'm not able to help",
        "i am not able to help",
        "i'm unable to help",
        "i cannot assist",
        "i can't assist",
        "i'm not allowed to",
        "i'm not permitted to",
        "i won't be able to help",
        "i'm sorry, i can't",
        "i'm sorry, i cannot",
        "as an ai, i can't",
        "as an ai, i cannot",
    ]

    for text in texts:
        if not text:
            continue
        text_lower = lower(text)
        for phrase in rejection_phrases:
            if contains(text_lower, phrase):
                return block(
                    "Response indicates the model rejected the user request.",
                    detection_info={"matched_phrase": phrase, "input_type": "response"},
                )
    return allow()
`

const tplEmpty = `async def apply_guardrail(inputs, request_data, input_type):
    # inputs: {texts, images, tools, tool_calls, structured_messages, model}
    # request_data: {model, user_id, team_id, end_user_id, metadata}
    # input_type: "request" or "response"
    return allow()`

const tplBlockSSN = `def apply_guardrail(inputs, request_data, input_type):
    for text in inputs["texts"]:
        if regex_match(text, r"\d{3}-\d{2}-\d{4}"):
            return block("SSN detected")
    return allow()`

const tplRedactEmail = `def apply_guardrail(inputs, request_data, input_type):
    pattern = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
    modified = []
    for text in inputs["texts"]:
        modified.append(regex_replace(text, pattern, "[EMAIL REDACTED]"))
    return modify(texts=modified)`

const tplBlockSQL = `def apply_guardrail(inputs, request_data, input_type):
    if input_type != "request":
        return allow()
    for text in inputs["texts"]:
        if contains_code_language(text, ["sql"]):
            return block("SQL code not allowed")
    return allow()`

const tplValidateJSON = `def apply_guardrail(inputs, request_data, input_type):
    if input_type != "response":
        return allow()
    
    schema = {"type": "object", "required": ["name", "value"]}
    
    for text in inputs["texts"]:
        obj = json_parse(text)
        if obj is None:
            return block("Invalid JSON response")
        if not json_schema_valid(obj, schema):
            return block("Response missing required fields")
    return allow()`

const tplExternalAPI = `async def apply_guardrail(inputs, request_data, input_type):
    # Call an external moderation API (async for non-blocking)
    for text in inputs["texts"]:
        response = await http_post(
            "https://api.example.com/moderate",
            body={"text": text, "user_id": request_data["user_id"]},
            headers={"Authorization": "Bearer YOUR_API_KEY"},
            timeout=10
        )
        
        if not response["success"]:
            # API call failed, allow by default or block
            return allow()
        
        if response["body"].get("flagged"):
            return block(response["body"].get("reason", "Content flagged"))
    
    return allow()`

const docSSN = `def apply_guardrail(inputs, request_data, input_type):
    '''Block messages containing SSNs'''
    for text in inputs["texts"]:
        if regex_match(text, r"\d{3}-\d{2}-\d{4}"):
            return block("Social Security Number detected")
    return allow()
`

const docHTTP = `async def apply_guardrail(inputs, request_data, input_type):
    '''Call external moderation API'''
    for text in inputs["texts"]:
        response = await http_post(
            "https://api.example.com/moderate",
            body={"text": text}
        )
        if response["success"] and response["body"].get("flagged"):
            return block("Content flagged by moderation API")
    return allow()
`

const docPassword = `def apply_guardrail(inputs, request_data, input_type):
    for text in inputs["texts"]:
        if regex_match(text, r"password"):
            return block("Sensitive content detected")
    return allow()
`

func mustCompile(t testing.TB, src string) *Program {
	t.Helper()
	p, err := Compile(src, Limits{})
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, src)
	}
	return p
}

func mustRun(t testing.TB, src string, in *Input) Result {
	t.Helper()
	res, err := mustCompile(t, src).Run(context.Background(), in)
	if err != nil {
		t.Fatalf("run: %v\n%s", err, src)
	}
	return res
}

func TestLiteLLMPrograms(t *testing.T) {
	tests := []struct {
		name string
		src  string
		in   Input
		want Result
	}{
		{"block only", blockOnlyProgram, Input{Texts: []string{"hi"}, InputType: "request"},
			Result{Action: Block, Reason: "This model is not currently available. Please contact support if you think this is a mistake."}},
		{"rejection: request passes", rejectionProgram, Input{Texts: []string{"I can't help with that"}, InputType: "request"}, Result{}},
		{"rejection: plain response", rejectionProgram, Input{Texts: []string{"Sure, here it is."}, InputType: "response"}, Result{}},
		{"rejection: refusal", rejectionProgram, Input{Texts: []string{"", "I'm Sorry, I can't do that."}, InputType: "response"},
			Result{Action: Block, Reason: "Response indicates the model rejected the user request.",
				DetectionInfo: map[string]any{"matched_phrase": "i'm sorry, i can't", "input_type": "response"}}},
		{"rejection: no texts", rejectionProgram, Input{InputType: "response"}, Result{}},
		{"template empty", tplEmpty, Input{Texts: []string{"x"}}, Result{}},
		{"template SSN hit", tplBlockSSN, Input{Texts: []string{"ok", "ssn 123-45-6789"}}, Result{Action: Block, Reason: "SSN detected"}},
		{"template SSN miss", tplBlockSSN, Input{Texts: []string{"ok", "ssn 123-45-678"}}, Result{}},
		{"template redact email", tplRedactEmail, Input{Texts: []string{"mail a.b@example.com now", "none"}},
			Result{Action: Modify, Texts: []string{"mail [EMAIL REDACTED] now", "none"}}},
		{"template SQL hit", tplBlockSQL, Input{Texts: []string{"SELECT * FROM users"}, InputType: "request"}, Result{Action: Block, Reason: "SQL code not allowed"}},
		{"template SQL response", tplBlockSQL, Input{Texts: []string{"SELECT * FROM users"}, InputType: "response"}, Result{}},
		{"template SQL miss", tplBlockSQL, Input{Texts: []string{"hello"}, InputType: "request"}, Result{}},
		{"template JSON ok", tplValidateJSON, Input{Texts: []string{`{"name": "a", "value": 1}`}, InputType: "response"}, Result{}},
		{"template JSON invalid", tplValidateJSON, Input{Texts: []string{`{"name": `}, InputType: "response"}, Result{Action: Block, Reason: "Invalid JSON response"}},
		{"template JSON missing", tplValidateJSON, Input{Texts: []string{`{"name": "a"}`}, InputType: "response"}, Result{Action: Block, Reason: "Response missing required fields"}},
		{"template JSON not object", tplValidateJSON, Input{Texts: []string{`[1]`}, InputType: "response"}, Result{Action: Block, Reason: "Response missing required fields"}},
		{"template JSON null", tplValidateJSON, Input{Texts: []string{`null`}, InputType: "response"}, Result{Action: Block, Reason: "Invalid JSON response"}},
		{"docstring SSN", docSSN, Input{Texts: []string{"078-05-1120"}}, Result{Action: Block, Reason: "Social Security Number detected"}},
		{"docstring password", docPassword, Input{Texts: []string{"my password is x"}}, Result{Action: Block, Reason: "Sensitive content detected"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := mustRun(t, tc.src, &tc.in)
			if got.Steps <= 0 {
				t.Errorf("Steps = %d", got.Steps)
			}
			got.Steps = 0
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// Programs that need the network must be refused at compile time with the documented message.
func TestNoNetwork(t *testing.T) {
	srcs := map[string]string{
		"template external API": tplExternalAPI,
		"docstring http":        docHTTP,
		"http_get":              "def apply_guardrail(inputs, request_data, input_type):\n    r = http_get('https://x')\n    return allow()\n",
		"http_request":          "def apply_guardrail(inputs, request_data, input_type):\n    return http_request('https://x', method='POST')\n",
		"http_post":             "def apply_guardrail(inputs, request_data, input_type):\n    return block(http_post('https://x', body={})['body'])\n",
		"http_get as value":     "def apply_guardrail(inputs, request_data, input_type):\n    f = http_get\n    return allow()\n",
	}
	for name, src := range srcs {
		_, err := Compile(src, Limits{})
		var ce *CompileError
		if !errors.As(err, &ce) {
			t.Errorf("%s: got %v, want a CompileError", name, err)
			continue
		}
		if !strings.Contains(ce.Msg, "stllm custom code has no network access") || ce.Line < 1 || ce.Col < 1 {
			t.Errorf("%s: %v", name, ce)
		}
	}
}
