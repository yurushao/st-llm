package convert

import (
	"encoding/base64"
	"strings"
)

// RoleDocument is the role under which the text of an attached file reaches the callbacks of
// MapInputTexts / MapResponsesInputTexts: the content of a document is data the user handed over, not
// something the user said, and content-safety checks treat the two differently.
const RoleDocument = "document"

// maxInlineFileText bounds the decoded size of an inline text file that is offered for inspection.
const maxInlineFileText = 8 << 20

// textMediaType reports whether a media type denotes human-readable text (parameters such as charset
// are ignored). Binary formats — PDF, Office documents, images, audio — are not: reading them takes an
// extractor the gateway does not have.
func textMediaType(mt string) bool {
	mt, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(mt)), ";")
	mt = strings.TrimSpace(mt)
	if strings.HasPrefix(mt, "text/") {
		return true
	}
	switch mt {
	case "application/json", "application/xml", "application/x-ndjson", "application/jsonl", "application/csv",
		"application/yaml", "application/x-yaml", "application/toml", "application/sql", "application/javascript",
		"application/x-sh", "application/xhtml+xml", "application/rtf", "application/markdown":
		return true
	}
	return strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml")
}

// mapBase64Text offers the text behind base64 data of a text media type to fn and returns the re-encoded
// replacement when fn changed it.
func mapBase64Text(mediaType, data string, fn func(role, text string) string) (string, bool) {
	if data == "" || !textMediaType(mediaType) || base64.StdEncoding.DecodedLen(len(data)) > maxInlineFileText {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(data), "=")); err != nil {
			return "", false
		}
	}
	text := string(raw)
	if n := fn(RoleDocument, text); n != text {
		return base64.StdEncoding.EncodeToString([]byte(n)), true
	}
	return "", false
}

// mapDataURLText is mapBase64Text for a "data:<media type>;base64,<data>" URL held in holder[key].
func mapDataURLText(holder map[string]any, key string, fn func(role, text string) string) int {
	s, _ := holder[key].(string)
	if !strings.HasPrefix(s, "data:") {
		return 0
	}
	meta, data, ok := strings.Cut(s[len("data:"):], ",")
	if !ok || !strings.HasSuffix(strings.ToLower(meta), ";base64") {
		return 0
	}
	mt := meta[:len(meta)-len(";base64")]
	if enc, changed := mapBase64Text(mt, data, fn); changed {
		holder[key] = "data:" + meta + "," + enc
		return 1
	}
	return 0
}

// walkInlineFiles visits the text of files attached inline (base64) to a chat request: OpenAI "file"
// parts (file.file_data data URLs) and Anthropic "document" blocks with a base64 source, including the
// ones inside tool results. Files of a binary media type and files passed by id or URL are skipped.
// Replacements are made IN PLACE; it returns their number.
func walkInlineFiles(body map[string]any, format string, fn func(role, text string) string) int {
	changed := 0
	var blocks func(content any)
	blocks = func(content any) {
		for _, rb := range asSlice(content) {
			b := asMap(rb)
			switch str(b["type"]) {
			case "file", "input_file": // OpenAI chat / Responses
				holder := b
				if f := asMap(b["file"]); f != nil {
					holder = f
				}
				changed += mapDataURLText(holder, "file_data", fn)
			case "document": // Anthropic
				src := asMap(b["source"])
				if str(src["type"]) == "base64" {
					if enc, ok := mapBase64Text(str(src["media_type"]), str(src["data"]), fn); ok {
						src["data"] = enc
						changed++
					}
				}
			case "tool_result":
				blocks(b["content"])
			}
		}
	}
	for _, rm := range asSlice(body["messages"]) {
		if m := asMap(rm); m != nil {
			blocks(m["content"])
		}
	}
	// Responses API: input items carry their parts in "content".
	for _, ri := range asSlice(body["input"]) {
		if it := asMap(ri); it != nil {
			blocks(it["content"])
		}
	}
	_ = format
	return changed
}
