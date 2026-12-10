package server

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"
)

// The spend log records, next to the gateway's own request id, the id the client saw in the response body
// (chatcmpl-…, msg_…, resp_…): it is what an application has at hand when it asks "what did this call cost".

const maxResponseID = 200

var idPrefix = []byte(`{"id":"`)

// responseID extracts the top-level "id" of a JSON response body ("" when there is none). Bodies normally
// start with the id, which is read without parsing the rest.
func responseID(body []byte) string {
	if bytes.HasPrefix(body, idPrefix) {
		rest := body[len(idPrefix):]
		if end := bytes.IndexByte(rest, '"'); end >= 0 && end <= maxResponseID && bytes.IndexByte(rest[:end], '\\') < 0 {
			return string(rest[:end])
		}
	}
	var head struct {
		ID string `json:"id"`
	}
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &head) != nil {
		return ""
	}
	return truncate(head.ID, maxResponseID)
}

// streamEventID extracts the response id from the first event of a stream: the chunk's own id (OpenAI), or the
// id nested in message_start (Anthropic) / response.created (Responses API).
func streamEventID(data []byte) string {
	if id := responseID(data); id != "" {
		return id
	}
	var head struct {
		Message  struct{ ID string } `json:"message"`
		Response struct{ ID string } `json:"response"`
	}
	if len(data) == 0 || json.Unmarshal(data, &head) != nil {
		return ""
	}
	if head.Message.ID != "" {
		return truncate(head.Message.ID, maxResponseID)
	}
	return truncate(head.Response.ID, maxResponseID)
}

// cacheHitID is the response id logged for a cache hit: the cached body's id is the one of the original
// (paid) call, so the hit gets a distinct value and a lookup by the original id finds exactly the paid row.
func cacheHitID(id string) string {
	if id == "" {
		return ""
	}
	return id + "_cache_hit" + strconv.FormatInt(time.Now().UnixNano(), 10)
}
