package server

import (
	"net/http"

	"stllm/internal/core"
)

// registerObjectAPIs adds the object-style and auxiliary OpenAI-compatible routes, with and without the /v1
// prefix (as LiteLLM serves them).
func (a *App) registerObjectAPIs(mux *routeMux) {
	route := func(method, path string, h http.HandlerFunc) {
		mux.HandleFunc(method+" /v1"+path, h)
		mux.HandleFunc(method+" "+path, h)
	}
	// videos (videos.go)
	route("POST", "/videos", a.handleVideoCreate)
	route("GET", "/videos", a.handleVideoList)
	route("POST", "/videos/edits", a.handleVideoDerive("edits"))
	route("POST", "/videos/extensions", a.handleVideoDerive("extensions"))
	route("GET", "/videos/{id}", a.handleVideoGet)
	route("DELETE", "/videos/{id}", a.handleVideoDelete)
	route("GET", "/videos/{id}/content", a.handleVideoContent)
	route("POST", "/videos/{id}/remix", a.handleVideoDerive("remix"))

	a.registerVectorStores(route)      // vector_stores.go (+ gateway-managed stores, vs_managed.go)
	a.registerSkills(mux)              // /v1/skills (skills.go)
	a.registerEvals(route)             // /v1/evals (evals.go)
	a.registerVectorStoreRegistry(mux) // /vector_store/*, /v1/rag/*, /vector_store/backends (vs_litellm.go, vs_backends.go)
	a.registerFineTuning(route)        // fine_tuning.go
	a.registerAssistants(route)        // assistants.go
	a.registerContainers(route)        // containers.go

	// stateless endpoints (endpoints_more.go)
	route("POST", "/moderations", a.handleModerations)
	route("POST", "/ocr", a.handleOCR)
	route("POST", "/search", a.handleSearch)
	route("POST", "/search/{search_tool_name}", a.handleSearch)
	route("GET", "/search/tools", a.handleSearchTools)
	route("POST", "/images/variations", a.handleFormModel(core.EndpointImageVariations))
	route("POST", "/audio/translations", a.handleFormModel(core.EndpointTranslation))
	route("POST", "/responses/compact", a.handleResponsesCompact)
	route("POST", "/responses/input_tokens", a.handleInputTokens)
	mux.HandleFunc("POST /utils/token_counter", a.handleTokenCounter)
	mux.HandleFunc("POST /utils/transform_request", a.admin(false, a.transformRequest))

	// operator views and the registration of fine-tuned models (objects_admin.go)
	mux.HandleFunc("GET /objects", a.admin(false, a.objectsList))
	mux.HandleFunc("GET /objects/{kind}/{id}", a.admin(false, a.objectInfo))
	mux.HandleFunc("POST /fine_tuning/jobs/{id}/register", a.admin(true, a.fineTuneRegister))
}
