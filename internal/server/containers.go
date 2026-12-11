package server

import (
	"net/http"
	"strings"

	"stllm/internal/core"
	"stllm/internal/provider"
)

// OpenAI Containers API: /v1/containers (create, list, retrieve, delete) and container files
// (/v1/containers/{id}/files: upload or reference, list, retrieve, delete, content).
//
// Containers are model-less and placed like vector stores (objects.go): next to the files they reference
// (`file_ids`), else by custom_llm_provider / target_model_names / model, else the default. They are
// tenant-isolated through the ownership index; a file upload is streamed from the parsed form and a file
// download is streamed back without buffering. The gateway does not price container time: the calls are
// logged with zero cost.

var containerAPI = objAPI{endpoint: core.EndpointContainers, kind: kindContainer, what: "Containers", nameField: "name"}

func (a *App) registerContainers(route func(method, path string, h http.HandlerFunc)) {
	route("POST", "/containers", a.objCreate(containerAPI, createOpts{audit: "container.create"}))
	route("GET", "/containers", a.objList(containerAPI, true))
	route("GET", "/containers/{id}", a.objGet(containerAPI))
	route("DELETE", "/containers/{id}", a.objDelete(containerAPI, "container.delete"))
	route("POST", "/containers/{id}/files", a.handleContainerFileCreate)
	route("GET", "/containers/{id}/files", a.objSub(containerAPI, subSpec{method: "GET", path: "/files", query: []string{"limit", "after", "order"}}))
	route("GET", "/containers/{id}/files/{file_id}", a.objSub(containerAPI, subSpec{method: "GET", path: "/files/{file_id}"}))
	route("DELETE", "/containers/{id}/files/{file_id}", a.objSub(containerAPI, subSpec{method: "DELETE", path: "/files/{file_id}", audit: "container.file.delete"}))
	route("GET", "/containers/{id}/files/{file_id}/content", a.objSub(containerAPI, subSpec{method: "GET", path: "/files/{file_id}/content", raw: true}))
}

// handleContainerFileCreate adds a file to a container: a multipart upload (streamed), or a JSON body that
// references an uploaded file ({"file_id": ...}), which must be the caller's and on the same deployment.
func (a *App) handleContainerFileCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointContainers, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	isForm := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/")
	if isForm {
		if !st.readUploadForm() {
			return
		}
	} else if !st.readJSON() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindContainer, r.PathValue("id"))
	if !ok {
		return
	}
	call := provider.Call{Endpoint: core.EndpointContainers, Path: "/" + o.ID + "/files"}
	if isForm {
		form := r.MultipartForm
		if fid := r.FormValue("file_id"); fid != "" { // a reference sent as a form field
			if _, ok := st.checkRefs(map[string]any{"file_id": fid}, &dep); !ok {
				return
			}
		}
		for _, f := range []string{"model", "target_model_names", "custom_llm_provider"} {
			delete(form.Value, f)
		}
		rd, ct := formStream(form, nil)
		defer rd.Close()
		call.BodyReader, call.ContentType = rd, ct
	} else {
		readTarget(r, st.body)
		if _, ok := st.checkRefs(st.body, &dep); !ok {
			return
		}
		raw, berr := upstreamBody(st.body, dep)
		if berr != nil {
			st.fail(berr)
			return
		}
		call.Body = raw
	}
	if !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, call)
	if !ok {
		return
	}
	a.audit(r, st.id, "container.file.create", kindContainer, o.ID, map[string]any{"file": objectID(resp.Body), "deployment_id": dep.ID, "owner": o.Owner})
	st.log.Tags = appendTag(st.log.Tags, "container:"+o.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finishOn(dep, core.Usage{}, 0)
}
