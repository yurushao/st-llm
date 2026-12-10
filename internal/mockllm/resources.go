package mockllm

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// This file adds the resource-style OpenAI endpoints to the mock: the Responses API (/responses and its
// sub-resources), Files (/files) and Batches (/batches). They are served under /v1, the bare path and Azure's
// /openai/v1 prefix. Key-driven failures (fail-500, cut-stream, no-usage ...) work as for chat.

type mockFile struct {
	obj     map[string]any
	content []byte // kept only up to maxStoredFile; larger uploads are hashed and counted
	sha     string
}

type mockBatch struct {
	obj   map[string]any
	key   string
	polls int
}

type resources struct {
	mu        sync.Mutex
	seq       int
	responses map[string]map[string]any // response id -> response object
	inputs    map[string][]any          // response id -> input items
	files     map[string]*mockFile
	batches   map[string]*mockBatch
	order     []string // file and batch ids in creation order

	uploaded   atomic.Int64 // file bytes received so far across all uploads (streaming assertions)
	lastUpload map[string]string
}

const maxStoredFile = 4 << 20

func (s *Server) res() *resources {
	s.resOnce.Do(func() {
		s.resources = &resources{responses: map[string]map[string]any{}, inputs: map[string][]any{},
			files: map[string]*mockFile{}, batches: map[string]*mockBatch{}}
	})
	return s.resources
}

// UploadedBytes reports how many file bytes the mock has read from uploads so far, including an upload still in
// flight. Tests use it to prove a gateway streams uploads instead of buffering them.
func (s *Server) UploadedBytes() int64 { return s.res().uploaded.Load() }

// LastUploadFields returns the multipart form fields (not the file) of the last upload.
func (s *Server) LastUploadFields() map[string]string {
	r := s.res()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastUpload
}

// FileSHA256 returns the hex SHA-256 of an uploaded file's content ("" when unknown).
func (s *Server) FileSHA256(id string) string {
	r := s.res()
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.files[id]; f != nil {
		return f.sha
	}
	return ""
}

// FileContent returns the stored content of an uploaded file (nil when unknown or too large to keep).
func (s *Server) FileContent(id string) []byte {
	r := s.res()
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.files[id]; f != nil {
		return f.content
	}
	return nil
}

func (s *Server) registerResources(mux *http.ServeMux) {
	route := func(method, path string, h func(http.ResponseWriter, *http.Request, string)) {
		wrap := func(w http.ResponseWriter, r *http.Request) {
			key := apiKey(r)
			s.mu.Lock()
			s.hits[key]++
			s.mu.Unlock()
			if s.minLatency > 0 {
				time.Sleep(s.minLatency)
			}
			if failFor(w, key, false) {
				_, _ = io.Copy(io.Discard, r.Body)
				return
			}
			h(w, r, key)
		}
		for _, prefix := range []string{"/v1", "", "/openai/v1"} {
			mux.HandleFunc(method+" "+prefix+path, wrap)
		}
	}
	route("POST", "/responses", s.responsesCreate)
	route("GET", "/responses/{id}", s.responsesGet)
	route("DELETE", "/responses/{id}", s.responsesDelete)
	route("POST", "/responses/{id}/cancel", s.responsesCancel)
	route("GET", "/responses/{id}/input_items", s.responsesInputItems)
	route("POST", "/files", s.filesCreate)
	route("GET", "/files", s.filesList)
	route("GET", "/files/{id}", s.filesGet)
	route("DELETE", "/files/{id}", s.filesDelete)
	route("GET", "/files/{id}/content", s.filesContent)
	route("POST", "/batches", s.batchesCreate)
	route("GET", "/batches", s.batchesList)
	route("GET", "/batches/{id}", s.batchesGet)
	route("POST", "/batches/{id}/cancel", s.batchesCancel)
}

func (r *resources) nextID(prefix string) string {
	r.seq++
	return fmt.Sprintf("%smock%d_%d", prefix, time.Now().UnixNano(), r.seq)
}

func notFound(w http.ResponseWriter, what, id string) {
	oaiErr(w, 404, "invalid_request_error", "not_found", fmt.Sprintf("No %s found with id '%s'.", what, id))
}

// ---------- Responses API ----------

// responsesUserText finds the last user text of a Responses request.
func responsesUserText(body map[string]any) string {
	switch in := body["input"].(type) {
	case string:
		return in
	case []any:
		for i := len(in) - 1; i >= 0; i-- {
			it, _ := in[i].(map[string]any)
			if it["role"] != "user" {
				continue
			}
			switch c := it["content"].(type) {
			case string:
				return c
			case []any:
				var sb strings.Builder
				for _, p := range c {
					if pm, ok := p.(map[string]any); ok && pm["type"] == "input_text" {
						t, _ := pm["text"].(string)
						sb.WriteString(t)
					}
				}
				return sb.String()
			}
		}
	}
	return ""
}

func responsesInputList(body map[string]any) []any {
	switch in := body["input"].(type) {
	case string:
		return []any{map[string]any{"id": "msg_in0", "type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": in}}}}
	case []any:
		return in
	}
	return nil
}

func (s *Server) responsesCreate(w http.ResponseWriter, r *http.Request, key string) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	s.mu.Lock()
	s.last["/responses"] = body
	s.mu.Unlock()
	res := s.res()

	model, _ := body["model"].(string)
	user := responsesUserText(body)
	turn := 1
	prev, _ := body["previous_response_id"].(string)
	if prev != "" {
		res.mu.Lock()
		p := res.responses[prev]
		res.mu.Unlock()
		if p == nil {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"message": fmt.Sprintf("Previous response with id '%s' not found.", prev),
				"type": "invalid_request_error", "param": "previous_response_id", "code": "previous_response_not_found"}})
			return
		}
		if n, ok := p["_turn"].(int); ok {
			turn = n + 1
		}
	}
	reply := "echo: " + user
	if turn > 1 {
		reply = fmt.Sprintf("echo(turn %d): %s", turn, user)
	}
	in, out := countTokens(fmt.Sprint(body["input"])+fmt.Sprint(body["instructions"])), countTokens(reply)
	var usage any
	if key != "no-usage" {
		usage = map[string]any{"input_tokens": in, "input_tokens_details": map[string]any{"cached_tokens": 0},
			"output_tokens": out, "output_tokens_details": map[string]any{"reasoning_tokens": 0}, "total_tokens": in + out}
	}
	_, hasTools := body["tools"]
	wantTool := hasTools && strings.Contains(user, "call_tool")

	res.mu.Lock()
	id := res.nextID("resp_")
	res.mu.Unlock()
	created := time.Now().Unix()
	base := func(status string, output []any, u any) map[string]any {
		store := true
		if v, ok := body["store"].(bool); ok {
			store = v
		}
		tools, _ := body["tools"].([]any)
		if tools == nil {
			tools = []any{}
		}
		return map[string]any{"id": id, "object": "response", "created_at": created, "status": status, "background": false, "error": nil,
			"incomplete_details": nil, "instructions": body["instructions"], "max_output_tokens": body["max_output_tokens"], "model": model,
			"output": output, "parallel_tool_calls": true, "previous_response_id": body["previous_response_id"],
			"reasoning": map[string]any{"effort": nil, "summary": nil}, "store": store, "temperature": 1.0,
			"text": map[string]any{"format": map[string]any{"type": "text"}}, "tool_choice": "auto", "tools": tools, "top_p": 1.0,
			"truncation": "disabled", "usage": u, "user": nil, "metadata": map[string]any{}}
	}
	msgID, fcID := "msg_"+id[5:], "fc_"+id[5:]
	textPart := func(t string) map[string]any {
		return map[string]any{"type": "output_text", "text": t, "annotations": []any{}, "logprobs": []any{}}
	}
	var item map[string]any
	if wantTool {
		item = map[string]any{"id": fcID, "type": "function_call", "status": "completed", "call_id": "call_mock1", "name": "get_weather", "arguments": `{"city":"北京"}`}
	} else {
		item = map[string]any{"id": msgID, "type": "message", "status": "completed", "role": "assistant", "content": []any{textPart(reply)}}
	}
	final := base("completed", []any{item}, usage)
	remember := func() {
		if st, ok := body["store"].(bool); ok && !st {
			return
		}
		stored := map[string]any{}
		for k, v := range final {
			stored[k] = v
		}
		stored["_turn"] = turn
		res.mu.Lock()
		res.responses[id] = stored
		res.inputs[id] = responsesInputList(body)
		res.mu.Unlock()
	}

	if stream, _ := body["stream"].(bool); !stream {
		remember()
		writeJSON(w, 200, final)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(200)
	delay := chunkDelay(key)
	seq := 0
	emit := func(typ string, fields map[string]any) {
		fields["type"], fields["sequence_number"] = typ, seq
		seq++
		sse(w, typ, fields)
	}
	emit("response.created", map[string]any{"response": base("in_progress", []any{}, nil)})
	emit("response.in_progress", map[string]any{"response": base("in_progress", []any{}, nil)})
	if wantTool {
		emit("response.output_item.added", map[string]any{"output_index": 0, "item": map[string]any{"id": fcID, "type": "function_call",
			"status": "in_progress", "call_id": "call_mock1", "name": "get_weather", "arguments": ""}})
		for _, p := range []string{`{"city":`, `"北京"}`} {
			time.Sleep(delay)
			emit("response.function_call_arguments.delta", map[string]any{"item_id": fcID, "output_index": 0, "delta": p})
		}
		emit("response.function_call_arguments.done", map[string]any{"item_id": fcID, "output_index": 0, "arguments": `{"city":"北京"}`})
	} else {
		emit("response.output_item.added", map[string]any{"output_index": 0, "item": map[string]any{"id": msgID, "type": "message",
			"status": "in_progress", "role": "assistant", "content": []any{}}})
		emit("response.content_part.added", map[string]any{"item_id": msgID, "output_index": 0, "content_index": 0, "part": textPart("")})
		for i, p := range splitPieces(reply, 4) {
			time.Sleep(delay)
			if key == "cut-stream" && i == 2 {
				panic(http.ErrAbortHandler)
			}
			emit("response.output_text.delta", map[string]any{"item_id": msgID, "output_index": 0, "content_index": 0, "delta": p, "logprobs": []any{}})
		}
		emit("response.output_text.done", map[string]any{"item_id": msgID, "output_index": 0, "content_index": 0, "text": reply, "logprobs": []any{}})
		emit("response.content_part.done", map[string]any{"item_id": msgID, "output_index": 0, "content_index": 0, "part": textPart(reply)})
	}
	emit("response.output_item.done", map[string]any{"output_index": 0, "item": item})
	remember()
	emit("response.completed", map[string]any{"response": final})
}

func (s *Server) storedResponse(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	res := s.res()
	id := r.PathValue("id")
	res.mu.Lock()
	obj := res.responses[id]
	res.mu.Unlock()
	if obj == nil {
		notFound(w, "response", id)
		return nil, false
	}
	out := map[string]any{}
	for k, v := range obj {
		if k != "_turn" {
			out[k] = v
		}
	}
	return out, true
}

func (s *Server) responsesGet(w http.ResponseWriter, r *http.Request, _ string) {
	if obj, ok := s.storedResponse(w, r); ok {
		writeJSON(w, 200, obj)
	}
}

func (s *Server) responsesDelete(w http.ResponseWriter, r *http.Request, _ string) {
	if _, ok := s.storedResponse(w, r); !ok {
		return
	}
	res := s.res()
	res.mu.Lock()
	delete(res.responses, r.PathValue("id"))
	delete(res.inputs, r.PathValue("id"))
	res.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "object": "response", "deleted": true})
}

func (s *Server) responsesCancel(w http.ResponseWriter, r *http.Request, _ string) {
	_, _ = io.Copy(io.Discard, r.Body)
	if obj, ok := s.storedResponse(w, r); ok {
		obj["status"] = "cancelled"
		writeJSON(w, 200, obj)
	}
}

func (s *Server) responsesInputItems(w http.ResponseWriter, r *http.Request, _ string) {
	if _, ok := s.storedResponse(w, r); !ok {
		return
	}
	res := s.res()
	res.mu.Lock()
	items := res.inputs[r.PathValue("id")]
	res.mu.Unlock()
	if items == nil {
		items = []any{}
	}
	first, last := any(nil), any(nil)
	if len(items) > 0 {
		f, _ := items[0].(map[string]any)
		l, _ := items[len(items)-1].(map[string]any)
		first, last = f["id"], l["id"]
	}
	writeJSON(w, 200, map[string]any{"object": "list", "data": items, "first_id": first, "last_id": last, "has_more": false})
}

// ---------- Files ----------

type countingHash struct {
	n   *atomic.Int64
	sum interface{ Write([]byte) (int, error) }
	buf *bytes.Buffer
	sz  int64
}

func (c *countingHash) Write(p []byte) (int, error) {
	_, _ = c.sum.Write(p)
	c.sz += int64(len(p))
	c.n.Add(int64(len(p)))
	if c.buf != nil {
		if c.sz <= maxStoredFile {
			c.buf.Write(p)
		} else {
			c.buf = nil
		}
	}
	return len(p), nil
}

func (s *Server) filesCreate(w http.ResponseWriter, r *http.Request, key string) {
	res := s.res()
	mr, err := r.MultipartReader()
	if err != nil {
		oaiErr(w, 400, "invalid_request_error", "invalid_multipart", "expected multipart/form-data: "+err.Error())
		return
	}
	fields := map[string]string{}
	var filename, sha string
	var size int64
	var content []byte
	gotFile := false
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			oaiErr(w, 400, "invalid_request_error", "invalid_multipart", "broken multipart body: "+perr.Error())
			return
		}
		if part.FormName() == "file" && part.FileName() != "" {
			h := sha256.New()
			ch := &countingHash{n: &res.uploaded, sum: h, buf: &bytes.Buffer{}}
			if _, cerr := io.Copy(ch, part); cerr != nil {
				oaiErr(w, 400, "invalid_request_error", "invalid_multipart", "upload aborted: "+cerr.Error())
				return
			}
			filename, size, sha, gotFile = part.FileName(), ch.sz, hex.EncodeToString(h.Sum(nil)), true
			if ch.buf != nil {
				content = ch.buf.Bytes()
			}
			continue
		}
		v, _ := io.ReadAll(io.LimitReader(part, 1<<20))
		fields[part.FormName()] = string(v)
	}
	res.mu.Lock()
	res.lastUpload = fields
	res.mu.Unlock()
	if !gotFile {
		oaiErr(w, 400, "invalid_request_error", "missing_file", "'file' is a required property")
		return
	}
	if fields["purpose"] == "" {
		oaiErr(w, 400, "invalid_request_error", "missing_purpose", "'purpose' is a required property")
		return
	}
	res.mu.Lock()
	id := res.nextID("file-")
	obj := map[string]any{"id": id, "object": "file", "bytes": size, "created_at": time.Now().Unix(), "filename": filename,
		"purpose": fields["purpose"], "status": "processed", "expires_at": nil, "status_details": nil}
	res.files[id] = &mockFile{obj: obj, content: content, sha: sha}
	res.order = append(res.order, id)
	res.mu.Unlock()
	_ = key
	writeJSON(w, 200, obj)
}

func (s *Server) filesList(w http.ResponseWriter, r *http.Request, _ string) {
	res := s.res()
	res.mu.Lock()
	data := []any{}
	for _, id := range res.order {
		if f := res.files[id]; f != nil && (r.URL.Query().Get("purpose") == "" || f.obj["purpose"] == r.URL.Query().Get("purpose")) {
			data = append(data, f.obj)
		}
	}
	res.mu.Unlock()
	writeJSON(w, 200, map[string]any{"object": "list", "data": data, "has_more": false})
}

func (s *Server) file(w http.ResponseWriter, r *http.Request) *mockFile {
	res := s.res()
	res.mu.Lock()
	f := res.files[r.PathValue("id")]
	res.mu.Unlock()
	if f == nil {
		notFound(w, "file", r.PathValue("id"))
	}
	return f
}

func (s *Server) filesGet(w http.ResponseWriter, r *http.Request, _ string) {
	if f := s.file(w, r); f != nil {
		writeJSON(w, 200, f.obj)
	}
}

func (s *Server) filesDelete(w http.ResponseWriter, r *http.Request, _ string) {
	if f := s.file(w, r); f != nil {
		res := s.res()
		res.mu.Lock()
		delete(res.files, r.PathValue("id"))
		res.mu.Unlock()
		writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "object": "file", "deleted": true})
	}
}

func (s *Server) filesContent(w http.ResponseWriter, r *http.Request, _ string) {
	if f := s.file(w, r); f != nil {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(f.content)
	}
}

// ---------- Batches ----------

func (s *Server) batchesCreate(w http.ResponseWriter, r *http.Request, key string) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	s.mu.Lock()
	s.last["/batches"] = body
	s.mu.Unlock()
	res := s.res()
	in, _ := body["input_file_id"].(string)
	endpoint, _ := body["endpoint"].(string)
	res.mu.Lock()
	f := res.files[in]
	res.mu.Unlock()
	if f == nil {
		oaiErr(w, 400, "invalid_request_error", "invalid_input_file", fmt.Sprintf("No file found with id '%s'.", in))
		return
	}
	if endpoint == "" {
		oaiErr(w, 400, "invalid_request_error", "missing_endpoint", "'endpoint' is a required property")
		return
	}
	now := time.Now().Unix()
	res.mu.Lock()
	id := res.nextID("batch_")
	obj := map[string]any{"id": id, "object": "batch", "endpoint": endpoint, "errors": nil, "input_file_id": in,
		"completion_window": body["completion_window"], "status": "validating", "output_file_id": nil, "error_file_id": nil,
		"created_at": now, "in_progress_at": nil, "expires_at": now + 86400, "finalizing_at": nil, "completed_at": nil, "failed_at": nil,
		"expired_at": nil, "cancelling_at": nil, "cancelled_at": nil,
		"request_counts": map[string]any{"total": 0, "completed": 0, "failed": 0}, "metadata": body["metadata"]}
	res.batches[id] = &mockBatch{obj: obj, key: key}
	res.order = append(res.order, id)
	res.mu.Unlock()
	writeJSON(w, 200, obj)
}

// advance moves a batch one step per retrieval: validating -> in_progress -> completed (writing the output file).
func (res *resources) advance(b *mockBatch) {
	switch b.obj["status"] {
	case "validating":
		b.obj["status"], b.obj["in_progress_at"] = "in_progress", time.Now().Unix()
	case "in_progress":
		in, _ := b.obj["input_file_id"].(string)
		var out bytes.Buffer
		lines, model := 0, ""
		if f := res.files[in]; f != nil {
			sc := bufio.NewScanner(bytes.NewReader(f.content))
			sc.Buffer(make([]byte, 64<<10), 8<<20)
			for sc.Scan() {
				var req struct {
					CustomID string         `json:"custom_id"`
					Body     map[string]any `json:"body"`
				}
				if json.Unmarshal(sc.Bytes(), &req) != nil {
					continue
				}
				lines++
				model, _ = req.Body["model"].(string)
				line, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("batch_req_%d", lines), "custom_id": req.CustomID, "error": nil,
					"response": map[string]any{"status_code": 200, "request_id": fmt.Sprintf("req_%d", lines), "body": map[string]any{
						"id": fmt.Sprintf("chatcmpl-b%d", lines), "object": "chat.completion", "model": model,
						"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "echo: " + lastUserText(req.Body)}}},
						"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}}})
				out.Write(line)
				out.WriteByte('\n')
			}
		}
		fid := res.nextID("file-")
		res.files[fid] = &mockFile{content: out.Bytes(), obj: map[string]any{"id": fid, "object": "file", "bytes": out.Len(),
			"created_at": time.Now().Unix(), "filename": "batch_output.jsonl", "purpose": "batch_output", "status": "processed"}}
		res.order = append(res.order, fid)
		now := time.Now().Unix()
		b.obj["status"], b.obj["output_file_id"], b.obj["completed_at"], b.obj["finalizing_at"] = "completed", fid, now, now
		b.obj["request_counts"] = map[string]any{"total": lines, "completed": lines, "failed": 0}
		b.obj["model"] = model
		if b.key != "no-usage" {
			b.obj["usage"] = map[string]any{"input_tokens": 10 * lines, "input_tokens_details": map[string]any{"cached_tokens": 0},
				"output_tokens": 5 * lines, "output_tokens_details": map[string]any{"reasoning_tokens": 0}, "total_tokens": 15 * lines}
		}
	}
}

func (s *Server) batch(w http.ResponseWriter, r *http.Request) *mockBatch {
	res := s.res()
	res.mu.Lock()
	b := res.batches[r.PathValue("id")]
	res.mu.Unlock()
	if b == nil {
		notFound(w, "batch", r.PathValue("id"))
	}
	return b
}

func copyObj(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (s *Server) batchesGet(w http.ResponseWriter, r *http.Request, _ string) {
	if b := s.batch(w, r); b != nil {
		res := s.res()
		res.mu.Lock()
		b.polls++
		res.advance(b)
		obj := copyObj(b.obj)
		res.mu.Unlock()
		writeJSON(w, 200, obj)
	}
}

func (s *Server) batchesCancel(w http.ResponseWriter, r *http.Request, _ string) {
	_, _ = io.Copy(io.Discard, r.Body)
	if b := s.batch(w, r); b != nil {
		res := s.res()
		res.mu.Lock()
		if b.obj["status"] != "completed" {
			now := time.Now().Unix()
			b.obj["status"], b.obj["cancelling_at"], b.obj["cancelled_at"] = "cancelled", now, now
		}
		obj := copyObj(b.obj)
		res.mu.Unlock()
		writeJSON(w, 200, obj)
	}
}

func (s *Server) batchesList(w http.ResponseWriter, _ *http.Request, _ string) {
	res := s.res()
	res.mu.Lock()
	ids := make([]string, 0, len(res.batches))
	for id := range res.batches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data := make([]any, 0, len(ids))
	for _, id := range ids {
		data = append(data, copyObj(res.batches[id].obj))
	}
	res.mu.Unlock()
	writeJSON(w, 200, map[string]any{"object": "list", "data": data, "has_more": false})
}
