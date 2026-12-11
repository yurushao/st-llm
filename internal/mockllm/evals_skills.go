package mockllm

import (
	"net/http"
	"strings"
	"time"
)

// Fakes of OpenAI's Evals API and Anthropic's Skills API, written from the API references: storage stand-ins
// with the documented object shapes. An eval run advances queued → in_progress → completed on successive
// reads and then reports per_model_usage for its data source model and every grader model of its eval
// (3 invocations, 100 prompt + 20 completion tokens each).

func (s *Server) registerEvalsSkills(route func(method, path string, h objHandler)) {
	route("POST", "/evals", s.evalCreate)
	route("GET", "/evals", s.objList("evals"))
	route("GET", "/evals/{id}", s.objGet("evals", "eval"))
	route("POST", "/evals/{id}", s.objModify("evals", "eval", "name", "metadata"))
	route("DELETE", "/evals/{id}", s.objDelete("evals", "eval.deleted"))
	route("POST", "/evals/{id}/runs", s.evalRunCreate)
	route("GET", "/evals/{id}/runs", s.evalRunList)
	route("GET", "/evals/{id}/runs/{sub}", s.evalRunGet)
	route("POST", "/evals/{id}/runs/{sub}", s.evalRunCancel)
	route("DELETE", "/evals/{id}/runs/{sub}", s.evalRunDelete)
	route("GET", "/evals/{id}/runs/{sub}/output_items", s.evalOutputItems)
	route("GET", "/evals/{id}/runs/{sub}/output_items/{item}", s.evalOutputItems)

	route("POST", "/skills", s.skillCreate)
	route("GET", "/skills", s.skillList)
	route("GET", "/skills/{id}", s.skillGet)
	route("DELETE", "/skills/{id}", s.skillDelete)
	route("POST", "/skills/{id}/versions", s.skillVersionCreate)
	route("GET", "/skills/{id}/versions", s.skillVersionList)
	route("GET", "/skills/{id}/versions/{ver}", s.skillVersionGet)
	route("DELETE", "/skills/{id}/versions/{ver}", s.skillVersionGet)
}

func (s *Server) evalCreate(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	o := s.objs()
	o.mu.Lock()
	obj := map[string]any{"id": o.id("eval_"), "object": "eval", "created_at": time.Now().Unix(), "name": body["name"],
		"data_source_config": body["data_source_config"], "testing_criteria": body["testing_criteria"], "metadata": orEmptyMap(body["metadata"])}
	o.put("evals", obj)
	out := copyObj(obj)
	o.mu.Unlock()
	writeJSON(w, 200, out)
}

func graderModels(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if s, ok := e.(string); ok && k == "model" {
				*out = append(*out, s)
				continue
			}
			graderModels(e, out)
		}
	case []any:
		for _, e := range t {
			graderModels(e, out)
		}
	}
}

func (s *Server) evalRunCreate(w http.ResponseWriter, r *http.Request, _ string, body map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	ev := o.get("evals", r.PathValue("id"))
	if ev == nil {
		notFound(w, "eval", r.PathValue("id"))
		return
	}
	ds, _ := body["data_source"].(map[string]any)
	var models []string
	if m, _ := ds["model"].(string); m != "" {
		models = append(models, m)
	}
	graderModels(ev["testing_criteria"], &models)
	run := map[string]any{"id": o.id("evalrun_"), "object": "eval.run", "eval_id": ev["id"], "created_at": time.Now().Unix(), "name": body["name"],
		"status": "queued", "model": ds["model"], "data_source": ds, "metadata": orEmptyMap(body["metadata"]), "per_model_usage": nil,
		"result_counts": map[string]any{"total": 0, "passed": 0, "failed": 0, "errored": 0}, "report_url": "https://platform.openai.com/evals/mock",
		"_models": models, "_reads": 0}
	o.put("eval_runs", run)
	writeJSON(w, 200, publicRun(run))
}

func publicRun(run map[string]any) map[string]any {
	out := copyObj(run)
	for k := range out {
		if strings.HasPrefix(k, "_") {
			delete(out, k)
		}
	}
	return out
}

// advance moves a run one step on each read.
func advance(run map[string]any) {
	n, _ := run["_reads"].(int)
	run["_reads"] = n + 1
	switch run["status"] {
	case "queued":
		run["status"] = "in_progress"
	case "in_progress":
		run["status"] = "completed"
		var usage []any
		models, _ := run["_models"].([]string)
		for _, m := range models {
			usage = append(usage, map[string]any{"model_name": m, "invocation_count": 3, "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "cached_tokens": 0})
		}
		run["per_model_usage"] = usage
		run["result_counts"] = map[string]any{"total": 3, "passed": 2, "failed": 1, "errored": 0}
	}
}

func (s *Server) evalRun(w http.ResponseWriter, r *http.Request) map[string]any {
	run := s.objs().get("eval_runs", r.PathValue("sub"))
	if run == nil || run["eval_id"] != r.PathValue("id") {
		notFound(w, "eval run", r.PathValue("sub"))
		return nil
	}
	return run
}

func (s *Server) evalRunGet(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	if run := s.evalRun(w, r); run != nil {
		advance(run)
		writeJSON(w, 200, publicRun(run))
	}
}

func (s *Server) evalRunList(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.list("eval_runs", r, func(m map[string]any) bool { return m["eval_id"] == r.PathValue("id") })
	data := out["data"].([]any)
	for i, d := range data {
		data[i] = publicRun(d.(map[string]any))
	}
	writeJSON(w, 200, out)
}

func (s *Server) evalRunCancel(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	if run := s.evalRun(w, r); run != nil {
		if run["status"] == "queued" || run["status"] == "in_progress" {
			run["status"] = "canceled"
			var usage []any
			if m, _ := run["model"].(string); m != "" {
				usage = append(usage, map[string]any{"model_name": m, "invocation_count": 1, "prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60, "cached_tokens": 0})
			}
			run["per_model_usage"] = usage
		}
		writeJSON(w, 200, publicRun(run))
	}
}

func (s *Server) evalRunDelete(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	if run := s.evalRun(w, r); run != nil {
		o.del("eval_runs", r.PathValue("sub"))
		writeJSON(w, 200, map[string]any{"object": "eval.run.deleted", "deleted": true, "run_id": r.PathValue("sub")})
	}
}

func (s *Server) evalOutputItems(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	item := map[string]any{"id": "outputitem_mock1", "object": "eval.run.output_item", "run_id": r.PathValue("sub"), "eval_id": r.PathValue("id"), "status": "pass"}
	if r.PathValue("item") != "" {
		writeJSON(w, 200, item)
		return
	}
	writeJSON(w, 200, map[string]any{"object": "list", "data": []any{item}, "has_more": false})
}

// ---------- Anthropic Skills ----------

var mockAnthropicSkills = []string{"docx", "pdf", "pptx", "xlsx"}

func anthropicSkill(id string) map[string]any {
	return map[string]any{"id": id, "type": "skill", "display_title": strings.ToUpper(id), "source": "anthropic", "latest_version": "20251013",
		"created_at": "2025-10-16T00:00:00Z", "updated_at": "2025-10-16T00:00:00Z"}
}

func anthropicNotFound(w http.ResponseWriter, what string) {
	writeJSON(w, 404, map[string]any{"type": "error", "error": map[string]any{"type": "not_found_error", "message": what + " not found"}})
}

func (s *Server) skillCreate(w http.ResponseWriter, r *http.Request, key string, body map[string]any) {
	if r.Header.Get("X-Api-Key") == "" {
		writeJSON(w, 401, map[string]any{"type": "error", "error": map[string]any{"type": "authentication_error", "message": "x-api-key required"}})
		return
	}
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	files := 0
	for k := range body {
		if strings.HasPrefix(k, "files") {
			files++
		}
	}
	if files == 0 {
		writeJSON(w, 400, map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "message": "files[] is required"}})
		return
	}
	obj := map[string]any{"id": o.id("skill_"), "type": "skill", "display_title": body["display_title"], "source": "custom",
		"latest_version": "1", "created_at": now, "updated_at": now, "_key": key}
	o.put("skills", obj)
	writeJSON(w, 200, publicRun(obj))
}

func (s *Server) skillList(w http.ResponseWriter, r *http.Request, key string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	data := []any{}
	if r.URL.Query().Get("source") != "custom" {
		for _, id := range mockAnthropicSkills {
			data = append(data, anthropicSkill(id))
		}
	}
	if r.URL.Query().Get("source") != "anthropic" {
		for _, id := range o.set("skills").order {
			if sk := o.get("skills", id); sk != nil && sk["_key"] == key {
				data = append(data, publicRun(sk))
			}
		}
	}
	writeJSON(w, 200, map[string]any{"data": data, "has_more": false, "next_page": nil})
}

func (s *Server) skillGet(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	id := r.PathValue("id")
	for _, a := range mockAnthropicSkills {
		if a == id {
			writeJSON(w, 200, anthropicSkill(id))
			return
		}
	}
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	if sk := o.get("skills", id); sk != nil {
		writeJSON(w, 200, publicRun(sk))
		return
	}
	anthropicNotFound(w, "skill")
}

func (s *Server) skillDelete(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.del("skills", r.PathValue("id")) {
		anthropicNotFound(w, "skill")
		return
	}
	writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "type": "skill_deleted"})
}

func (s *Server) skillVersionCreate(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	sk := o.get("skills", r.PathValue("id"))
	if sk == nil {
		anthropicNotFound(w, "skill")
		return
	}
	v := map[string]any{"id": o.id("skillver_"), "type": "skill_version", "skill_id": sk["id"], "version": time.Now().Format("20060102150405"),
		"created_at": time.Now().UTC().Format(time.RFC3339)}
	sk["latest_version"] = v["version"]
	o.put("skill_versions", v)
	writeJSON(w, 200, v)
}

func (s *Server) skillVersionList(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	data := []any{}
	for _, id := range o.set("skill_versions").order {
		if v := o.get("skill_versions", id); v != nil && v["skill_id"] == r.PathValue("id") {
			data = append(data, copyObj(v))
		}
	}
	writeJSON(w, 200, map[string]any{"data": data, "has_more": false, "next_page": nil})
}

func (s *Server) skillVersionGet(w http.ResponseWriter, r *http.Request, _ string, _ map[string]any) {
	o := s.objs()
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, id := range o.set("skill_versions").order {
		if v := o.get("skill_versions", id); v != nil && v["skill_id"] == r.PathValue("id") && v["version"] == r.PathValue("ver") {
			if r.Method == http.MethodDelete {
				o.del("skill_versions", id)
				writeJSON(w, 200, map[string]any{"id": r.PathValue("ver"), "type": "skill_version_deleted"})
				return
			}
			writeJSON(w, 200, copyObj(v))
			return
		}
	}
	anthropicNotFound(w, "skill version")
}
