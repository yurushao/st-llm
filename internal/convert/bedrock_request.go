package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strconv"
	"strings"

	"stllm/internal/core"
)

// AWS Bedrock Converse API (request side). Wire reference:
//
//	https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
//	https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ContentBlock.html
//	https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolConfiguration.html

// brJSONToolName is the synthetic tool that carries response_format json_schema (LiteLLM convention): the
// response converters unwrap a toolUse with exactly this name back into message content.
const brJSONToolName = "json_tool_call"

// brPlaceholderText fills a message that would otherwise have no content (Converse rejects empty content
// arrays and blank text blocks).
const brPlaceholderText = "."

// brPassthroughFields are Converse top-level fields copied verbatim from the OpenAI body when present.
var brPassthroughFields = []string{
	"guardrailConfig", "additionalModelResponseFieldPaths", "performanceConfig", "serviceTier",
	"requestMetadata", "promptVariables",
}

type brReqState struct {
	docNames map[string]int
	autoID   int
}

// OpenAIToBedrockRequest converts an OpenAI chat-completions request (decoded with UseNumber; never mutated) into a
// Converse / ConverseStream request body. model is the upstream model id (used for model-family quirks only; it is
// not put in the body). defaultMaxTokens is used when the request sets neither max_tokens nor
// max_completion_tokens (<=0: omit).
//
// Notable behaviour:
//   - system/developer messages become top-level system text blocks; cache_control becomes a cachePoint block.
//   - consecutive same-role messages are merged, tool results travel in the following user message (placed first),
//     the conversation is made to start with a user message and no message is left without content.
//   - tool results that answer no tool call of the preceding assistant turn are kept as plain text; tool calls
//     left unanswered mid-conversation get a synthetic error result (Converse rejects both shapes otherwise).
//   - http(s) image URLs are refused (the gateway does not fetch them); only data: URLs map to image blocks.
//   - response_format json_schema is carried by a forced synthetic tool ("json_tool_call") when the request has no
//     tools of its own; json_object has no native equivalent and is dropped.
//   - only fields Converse accepts are emitted; other OpenAI params (n, seed, logprobs, penalties, user, ...) are dropped.
func OpenAIToBedrockRequest(body map[string]any, model string, defaultMaxTokens int) (map[string]any, error) {
	rawMsgs, ok := body["messages"].([]any)
	if !ok {
		return nil, core.ErrBadRequest("messages 必须是数组")
	}
	st := &brReqState{docNames: map[string]int{}}
	family := brModelFamily(model)

	var system []any
	var msgs []any
	nonSystem := 0
	appendBlocks := func(role string, blocks []any) {
		nonSystem++
		if n := len(msgs); n > 0 {
			last := msgs[n-1].(map[string]any)
			if last["role"] == role {
				last["content"] = append(last["content"].([]any), blocks...)
				return
			}
		}
		if blocks == nil {
			blocks = []any{}
		}
		msgs = append(msgs, map[string]any{"role": role, "content": blocks})
	}
	for _, rm := range rawMsgs {
		m := asMap(rm)
		if m == nil {
			continue
		}
		msgCache := m["cache_control"] != nil
		switch str(m["role"]) {
		case "system", "developer":
			blocks := brTextBlocks(m["content"])
			if msgCache && len(blocks) > 0 {
				blocks = append(blocks, brCachePoint())
			}
			system = append(system, blocks...)
		case "assistant":
			var blocks []any
			for _, rtb := range asSlice(m["thinking_blocks"]) {
				tb := asMap(rtb)
				switch str(tb["type"]) {
				case "thinking":
					if sig := str(tb["signature"]); sig != "" { // unsigned reasoning is rejected upstream
						blocks = append(blocks, map[string]any{"reasoningContent": map[string]any{
							"reasoningText": map[string]any{"text": str(tb["thinking"]), "signature": sig}}})
					}
				case "redacted_thinking":
					if data := str(tb["data"]); data != "" {
						blocks = append(blocks, map[string]any{"reasoningContent": map[string]any{"redactedContent": data}})
					}
				}
			}
			blocks = append(blocks, brTextBlocks(m["content"])...)
			for _, rc := range asSlice(m["tool_calls"]) {
				tc := asMap(rc)
				fn := asMap(tc["function"])
				if tc == nil || fn == nil {
					continue
				}
				id := str(tc["id"])
				if id == "" {
					st.autoID++
					id = "call_auto_" + strconv.Itoa(st.autoID)
				}
				blocks = append(blocks, brToolUse(id, str(fn["name"]), fn["arguments"]))
			}
			if fc := asMap(m["function_call"]); fc != nil && str(fc["name"]) != "" { // legacy function calling
				blocks = append(blocks, brToolUse("call_"+str(fc["name"]), str(fc["name"]), fc["arguments"]))
			}
			if msgCache && len(blocks) > 0 {
				blocks = append(blocks, brCachePoint())
			}
			appendBlocks("assistant", blocks)
		case "tool", "function":
			id := str(m["tool_call_id"])
			if id == "" && str(m["role"]) == "function" && str(m["name"]) != "" {
				id = "call_" + str(m["name"])
			}
			content, err := brToolResultContent(m["content"])
			if err != nil {
				return nil, err
			}
			tr := map[string]any{"toolUseId": brToolID(id), "content": content}
			if id == "" {
				tr["toolUseId"] = ""
			}
			if isErr, _ := m["is_error"].(bool); isErr {
				tr["status"] = "error"
			}
			blocks := []any{map[string]any{"toolResult": tr}}
			if msgCache {
				blocks = append(blocks, brCachePoint())
			}
			appendBlocks("user", blocks)
		default: // user and anything unknown is treated as user input
			blocks, err := st.userBlocks(m["content"])
			if err != nil {
				return nil, err
			}
			if msgCache && len(blocks) > 0 {
				blocks = append(blocks, brCachePoint())
			}
			appendBlocks("user", blocks)
		}
	}
	if nonSystem == 0 {
		return nil, core.ErrBadRequest("messages must contain at least one user message (Bedrock Converse 不接受只有 system 的对话)")
	}
	if msgs[0].(map[string]any)["role"] != "user" {
		msgs = append([]any{map[string]any{"role": "user", "content": []any{map[string]any{"text": brPlaceholderText}}}}, msgs...)
	}
	toolNames := brRepairToolBlocks(msgs)
	for _, rm := range msgs {
		m := rm.(map[string]any)
		blocks := m["content"].([]any)
		real := false
		for _, b := range blocks {
			if _, isCache := b.(map[string]any)["cachePoint"]; !isCache {
				real = true
				break
			}
		}
		if !real {
			m["content"] = append([]any{map[string]any{"text": brPlaceholderText}}, blocks...)
		}
	}

	out := make(map[string]any, 8)
	out["messages"] = msgs
	if len(system) > 0 {
		out["system"] = system
	}

	// ---- inference parameters ----
	maxTokens := int64(0)
	if v, ok := toInt(body["max_completion_tokens"]); ok && v > 0 {
		maxTokens = v
	} else if v, ok := toInt(body["max_tokens"]); ok && v > 0 {
		maxTokens = v
	}
	if maxTokens <= 0 && defaultMaxTokens > 0 {
		maxTokens = int64(defaultMaxTokens)
	}

	// ---- reasoning ----
	extra := map[string]any{}
	thinkingOn := false
	if th := asMap(body["thinking"]); th != nil {
		extra["thinking"] = deepCopy(th)
		t := str(th["type"])
		thinkingOn = t == "enabled" || t == "adaptive"
	} else if effort := strings.ToLower(str(body["reasoning_effort"])); effort != "" && effort != "none" && effort != "disabled" {
		switch family {
		case "anthropic":
			if effort == "minimal" {
				effort = "low"
			}
			if budget, ok := reasoningBudgets[effort]; ok {
				if maxTokens > 0 && maxTokens <= budget {
					maxTokens += budget
				}
				extra["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
				thinkingOn = true
			}
		case "nova":
			level := ""
			switch effort {
			case "minimal", "low":
				level = "low"
			case "medium":
				level = "medium"
			case "high", "xhigh", "max":
				level = "high"
			}
			if level != "" {
				extra["reasoningConfig"] = map[string]any{"type": "enabled", "maxReasoningEffort": level}
			}
		default:
			extra["reasoning_effort"] = effort
		}
	}

	inf := map[string]any{}
	if maxTokens > 0 {
		inf["maxTokens"] = maxTokens
	}
	if _, ok := toFloat(body["temperature"]); ok && !thinkingOn {
		inf["temperature"] = body["temperature"]
	}
	if f, ok := toFloat(body["top_p"]); ok && (!thinkingOn || (f >= 0.95 && f <= 1)) {
		inf["topP"] = body["top_p"]
	}
	switch s := body["stop"].(type) {
	case string:
		if strings.TrimSpace(s) != "" {
			inf["stopSequences"] = []any{s}
		}
	case []any:
		var seqs []any
		for _, e := range s {
			if es, ok := e.(string); ok && strings.TrimSpace(es) != "" {
				seqs = append(seqs, es)
			}
		}
		if len(seqs) > 0 {
			inf["stopSequences"] = seqs
		}
	}
	if len(inf) > 0 {
		out["inferenceConfig"] = inf
	}
	if _, ok := toInt(body["top_k"]); ok {
		switch family {
		case "anthropic":
			if !thinkingOn {
				extra["top_k"] = body["top_k"]
			}
		case "nova":
			extra["inferenceConfig"] = map[string]any{"topK": body["top_k"]}
		}
	}

	// ---- tools ----
	var tools []any
	declared := map[string]bool{}
	for _, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		fn := asMap(t["function"])
		name := str(fn["name"])
		if fn == nil || name == "" {
			continue // non-function tool types have no Converse equivalent
		}
		spec := map[string]any{"name": name}
		if d, ok := fn["description"].(string); ok && d != "" {
			spec["description"] = d
		}
		if p := asMap(fn["parameters"]); p != nil {
			spec["inputSchema"] = map[string]any{"json": deepCopy(p)}
		} else {
			spec["inputSchema"] = map[string]any{"json": brEmptySchema()}
		}
		tools = append(tools, map[string]any{"toolSpec": spec})
		declared[name] = true
		if t["cache_control"] != nil || fn["cache_control"] != nil {
			tools = append(tools, brCachePoint())
		}
	}
	var choice map[string]any
	none := false
	switch tc := body["tool_choice"].(type) {
	case string:
		switch tc {
		case "auto":
			choice = map[string]any{"auto": map[string]any{}}
		case "required":
			choice = map[string]any{"any": map[string]any{}}
		case "none":
			none = true
		}
	case map[string]any:
		if name := str(asMap(tc["function"])["name"]); name != "" && declared[name] {
			choice = map[string]any{"tool": map[string]any{"name": name}}
		}
	}
	if len(tools) == 0 {
		choice = nil
		// response_format json_schema: a forced synthetic tool whose input is the structured answer.
		if rf := asMap(body["response_format"]); rf != nil && str(rf["type"]) == "json_schema" && !none {
			js := asMap(rf["json_schema"])
			if schema := asMap(js["schema"]); schema != nil {
				spec := map[string]any{"name": brJSONToolName, "inputSchema": map[string]any{"json": deepCopy(schema)}}
				if name := str(js["name"]); name != "" {
					spec["description"] = name
				}
				tools = append(tools, map[string]any{"toolSpec": spec})
				declared[brJSONToolName] = true
				choice = map[string]any{"tool": map[string]any{"name": brJSONToolName}}
			}
		}
	}
	if len(toolNames) > 0 {
		// The history carries toolUse / toolResult blocks: Converse then requires toolConfig, with every
		// tool that was called declared.
		for _, name := range toolNames {
			if !declared[name] {
				declared[name] = true
				tools = append(tools, map[string]any{"toolSpec": map[string]any{
					"name": name, "inputSchema": map[string]any{"json": brEmptySchema()}}})
			}
		}
		if none {
			choice = nil
		}
	} else if none {
		tools, choice = nil, nil
	}
	if thinkingOn && choice != nil && choice["auto"] == nil {
		choice = map[string]any{"auto": map[string]any{}} // forced tool use is rejected with thinking on
	}
	if len(tools) > 0 {
		tc := map[string]any{"tools": tools}
		if choice != nil {
			tc["toolChoice"] = choice
		}
		out["toolConfig"] = tc
	}

	// ---- passthrough ----
	for k, v := range asMap(body["additionalModelRequestFields"]) { // explicit keys win
		extra[k] = deepCopy(v)
	}
	if len(extra) > 0 {
		out["additionalModelRequestFields"] = extra
	}
	for _, k := range brPassthroughFields {
		if v, ok := body[k]; ok && v != nil {
			out[k] = deepCopy(v)
		}
	}
	return out, nil
}

func brCachePoint() map[string]any {
	return map[string]any{"cachePoint": map[string]any{"type": "default"}}
}

func brEmptySchema() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{}}
}

// brModelFamily classifies a Bedrock model id, inference-profile id or ARN for model-specific request fields.
func brModelFamily(model string) string {
	m := strings.ToLower(model)
	switch {
	case strings.Contains(m, "anthropic.") || strings.Contains(m, "claude"):
		return "anthropic"
	case strings.Contains(m, "amazon.nova") || strings.Contains(m, "nova-"):
		return "nova"
	}
	return ""
}

// brToolID maps a tool-call id onto what Converse accepts (^[a-zA-Z0-9_.:-]{1,64}$). The mapping is
// deterministic so a toolUse and its toolResult stay paired: other characters become '_', ids longer than 64
// keep a 47-character prefix followed by '_' and 16 hex digits of the SHA-256 of the original id.
func brToolID(id string) string {
	if id == "" {
		return "call_empty"
	}
	ok := len(id) <= 64
	for i := 0; ok && i < len(id); i++ {
		ok = brToolIDChar(id[i])
	}
	if ok {
		return id
	}
	b := []byte(id)
	for i, c := range b {
		if !brToolIDChar(c) {
			b[i] = '_'
		}
	}
	if len(b) > 64 {
		sum := sha256.Sum256([]byte(id))
		b = append(append(b[:47], '_'), hex.EncodeToString(sum[:8])...)
	}
	return string(b)
}

func brToolIDChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == ':' || c == '-'
}

func brToolUse(id, name string, args any) map[string]any {
	if name == "" {
		name = "unknown_tool"
	}
	return map[string]any{"toolUse": map[string]any{"toolUseId": brToolID(id), "name": name, "input": brToolInput(args)}}
}

// brToolInput turns OpenAI function arguments into the JSON object Converse expects: {} when empty or
// invalid, {"value": v} for a non-object JSON value.
func brToolInput(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return deepCopy(a).(map[string]any)
	case string:
		if strings.TrimSpace(a) == "" {
			break
		}
		dec := json.NewDecoder(strings.NewReader(a))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err != nil || dec.More() {
			break
		}
		if m, ok := parsed.(map[string]any); ok {
			return m
		}
		if parsed != nil {
			return map[string]any{"value": parsed}
		}
	}
	return map[string]any{}
}

// brTextBlocks converts text-only content (system, assistant) into text blocks; blank text is dropped and a
// part carrying cache_control is followed by a cachePoint.
func brTextBlocks(content any) []any {
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return nil
		}
		return []any{map[string]any{"text": c}}
	case []any:
		var blocks []any
		for _, rp := range c {
			p := asMap(rp)
			if p == nil {
				if s, ok := rp.(string); ok && strings.TrimSpace(s) != "" {
					blocks = append(blocks, map[string]any{"text": s})
				}
				continue
			}
			text := ""
			switch str(p["type"]) {
			case "text", "input_text", "output_text":
				text = str(p["text"])
			case "refusal":
				text = str(p["refusal"])
			}
			if strings.TrimSpace(text) == "" {
				continue
			}
			blocks = append(blocks, map[string]any{"text": text})
			if p["cache_control"] != nil {
				blocks = append(blocks, brCachePoint())
			}
		}
		return blocks
	}
	return nil
}

// userBlocks converts user content (string or parts) into Converse content blocks.
func (st *brReqState) userBlocks(content any) ([]any, error) {
	parts, ok := content.([]any)
	if !ok {
		return brTextBlocks(content), nil
	}
	var blocks []any
	for _, rp := range parts {
		p := asMap(rp)
		if p == nil {
			if s, ok := rp.(string); ok && strings.TrimSpace(s) != "" {
				blocks = append(blocks, map[string]any{"text": s})
			}
			continue
		}
		var b map[string]any
		switch typ := str(p["type"]); typ {
		case "text", "input_text":
			if text := str(p["text"]); strings.TrimSpace(text) != "" {
				b = map[string]any{"text": text}
			}
		case "image_url":
			img, err := brImageBlock(p["image_url"])
			if err != nil {
				return nil, err
			}
			b = img
		case "file":
			doc, err := st.documentBlock(asMap(p["file"]))
			if err != nil {
				return nil, err
			}
			b = doc
		case "":
			// untyped part: nothing to map
		default:
			return nil, core.ErrBadRequest("Bedrock Converse 不支持的消息内容类型: " + brClip(typ, 64))
		}
		if b == nil {
			continue
		}
		blocks = append(blocks, b)
		if p["cache_control"] != nil {
			blocks = append(blocks, brCachePoint())
		}
	}
	return blocks, nil
}

func brClip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// brImageBlock maps an OpenAI image_url (string or {"url": ...}) onto an image block. Only data: URLs work:
// the gateway does not fetch remote images and Converse has no URL source.
func brImageBlock(v any) (map[string]any, error) {
	url := str(v)
	if iu := asMap(v); iu != nil {
		url = str(iu["url"])
	}
	if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
		return nil, core.ErrBadRequest("Bedrock 仅支持内联图片: image_url 必须是 base64 data URL (Bedrock needs inline data: URL images)")
	}
	mime, data, ok := parseDataURL(url)
	if !ok || data == "" {
		return nil, core.ErrBadRequest("image_url 必须是 base64 data URL (Bedrock needs inline data: URL images)")
	}
	if mime == "" {
		mime = sniffImageMIME(data)
	}
	format := ""
	switch strings.ToLower(mime) {
	case "image/png":
		format = "png"
	case "image/jpeg", "image/jpg":
		format = "jpeg"
	case "image/gif":
		format = "gif"
	case "image/webp":
		format = "webp"
	default:
		return nil, core.ErrBadRequest("Bedrock 不支持的图片类型 (仅 png / jpeg / gif / webp): " + brClip(mime, 64))
	}
	return map[string]any{"image": map[string]any{"format": format, "source": map[string]any{"bytes": data}}}, nil
}

var brDocFormats = map[string]string{
	"application/pdf":    "pdf",
	"text/csv":           "csv",
	"application/msword": "doc",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
	"application/vnd.ms-excel": "xls",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
	"text/html":     "html",
	"text/plain":    "txt",
	"text/markdown": "md",
}

var brDocExts = map[string]string{
	".pdf": "pdf", ".csv": "csv", ".doc": "doc", ".docx": "docx", ".xls": "xls", ".xlsx": "xlsx",
	".html": "html", ".htm": "html", ".txt": "txt", ".md": "md",
}

// documentBlock maps an OpenAI file part with inline data onto a document block. Document names must be
// unique within a request, so repeated names get a numeric suffix.
func (st *brReqState) documentBlock(file map[string]any) (map[string]any, error) {
	mime, data, ok := parseDataURL(str(file["file_data"]))
	if !ok || data == "" {
		return nil, core.ErrBadRequest("Bedrock 仅支持内联文件: file.file_data 必须是 base64 data URL")
	}
	filename := str(file["filename"])
	ext := strings.ToLower(path.Ext(filename))
	format, known := brDocFormats[strings.ToLower(mime)]
	if !known {
		if format, known = brDocExts[ext]; !known {
			return nil, core.ErrBadRequest("Bedrock 不支持的文件类型 (pdf/csv/doc/docx/xls/xlsx/html/txt/md): " + brClip(mime, 64))
		}
	}
	if _, isDocExt := brDocExts[ext]; isDocExt {
		filename = filename[:len(filename)-len(ext)]
	}
	name := brDocName(filename)
	st.docNames[name]++
	if n := st.docNames[name]; n > 1 {
		name += "-" + strconv.Itoa(n)
	}
	return map[string]any{"document": map[string]any{"format": format, "name": name, "source": map[string]any{"bytes": data}}}, nil
}

// brDocName keeps what a document name may contain: alphanumerics, single spaces, hyphens, parentheses and
// square brackets. Everything else becomes a hyphen.
func brDocName(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < 180; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '(' || c == ')' || c == '[' || c == ']':
			b = append(b, c)
		case c == ' ' || c == '\t':
			if len(b) > 0 && b[len(b)-1] != ' ' {
				b = append(b, ' ')
			}
		default:
			b = append(b, '-')
		}
	}
	name := strings.TrimSpace(string(b))
	if strings.Trim(name, "-") == "" {
		return "document"
	}
	return name
}

// brToolResultContent converts the content of a tool message into toolResult content blocks: one text block
// (never blank) followed by any inline images.
func brToolResultContent(content any) ([]any, error) {
	var text strings.Builder
	var images []any
	switch c := content.(type) {
	case string:
		text.WriteString(c)
	case []any:
		for _, rp := range c {
			p := asMap(rp)
			if p == nil {
				if s, ok := rp.(string); ok {
					brJoin(&text, s)
				}
				continue
			}
			switch str(p["type"]) {
			case "text", "input_text", "output_text":
				brJoin(&text, str(p["text"]))
			case "image_url":
				img, err := brImageBlock(p["image_url"])
				if err != nil {
					return nil, err
				}
				images = append(images, img)
			}
		}
	case nil:
	default:
		if j := toJSON(c); j != nil {
			text.Write(j)
		}
	}
	t := text.String()
	if strings.TrimSpace(t) == "" {
		t = "(no output)"
	}
	return append([]any{map[string]any{"text": t}}, images...), nil
}

func brJoin(b *strings.Builder, s string) {
	if s == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	b.WriteString(s)
}

// brRepairToolBlocks makes the tool-use structure of merged messages acceptable to Converse and returns the
// names of the tools the history calls (in first-use order):
//   - a toolResult must answer a toolUse of the immediately preceding assistant message, once; one without
//     an id adopts the first unanswered call, any other stray result is kept as plain text;
//   - a toolUse left unanswered by the following user message gets a synthetic error result;
//   - toolResult blocks come first in their user message (a cachePoint directly after one moves with it).
func brRepairToolBlocks(msgs []any) []string {
	var names []string
	seenName := map[string]bool{}
	var pending []string // toolUse ids of the preceding assistant message
	for _, rm := range msgs {
		m := rm.(map[string]any)
		blocks := m["content"].([]any)
		if m["role"] == "assistant" {
			pending = pending[:0]
			seenID := map[string]bool{}
			for _, rb := range blocks {
				tu := asMap(rb.(map[string]any)["toolUse"])
				if tu == nil {
					continue
				}
				id := str(tu["toolUseId"])
				for n := 2; seenID[id]; n++ { // duplicate ids within one turn are rejected upstream
					id = brToolID(str(tu["toolUseId"]) + "_" + strconv.Itoa(n))
				}
				tu["toolUseId"] = id
				seenID[id] = true
				pending = append(pending, id)
				if name := str(tu["name"]); !seenName[name] {
					seenName[name] = true
					names = append(names, name)
				}
			}
			continue
		}
		answered := map[string]bool{}
		open := map[string]bool{}
		for _, id := range pending {
			open[id] = true
		}
		var results, rest []any
		for i := 0; i < len(blocks); i++ {
			b := blocks[i].(map[string]any)
			tr := asMap(b["toolResult"])
			if tr == nil {
				rest = append(rest, b)
				continue
			}
			id := str(tr["toolUseId"])
			if id == "" {
				for _, p := range pending {
					if !answered[p] {
						id = p
						break
					}
				}
				tr["toolUseId"] = id
			}
			if id == "" || !open[id] || answered[id] {
				// A result nothing asked for: keep what it says as ordinary user content.
				rest = append(rest, asSlice(tr["content"])...)
				continue
			}
			answered[id] = true
			results = append(results, b)
			if i+1 < len(blocks) {
				if _, isCache := blocks[i+1].(map[string]any)["cachePoint"]; isCache {
					results = append(results, blocks[i+1])
					i++
				}
			}
		}
		var missing []any
		for _, id := range pending {
			if !answered[id] {
				missing = append(missing, map[string]any{"toolResult": map[string]any{
					"toolUseId": id, "status": "error",
					"content": []any{map[string]any{"text": "(no tool result was provided)"}},
				}})
			}
		}
		out := make([]any, 0, len(blocks)+len(missing))
		out = append(append(append(out, results...), missing...), rest...)
		m["content"] = out
		pending = pending[:0]
	}
	return names
}
