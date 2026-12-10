package server

import (
	"net/http"
	"regexp"
	"sort"
	"strings"

	"stllm/internal/auth"
)

// routeMux is the gateway's ServeMux. It remembers every pattern registered on it, and /openapi.json is
// generated from that list: a route cannot exist without being described, and the description cannot name a
// route that does not exist.
type routeMux struct {
	*http.ServeMux
	routes []string
}

func newRouteMux() *routeMux { return &routeMux{ServeMux: http.NewServeMux()} }

func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.routes = append(m.routes, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}

func (m *routeMux) Handle(pattern string, h http.Handler) {
	m.routes = append(m.routes, pattern)
	m.ServeMux.Handle(pattern, h)
}

// openAPITags maps a path prefix to its tag, first match wins (longest prefixes first where they overlap).
var openAPITags = []struct{ prefix, tag string }{
	{"/v1/", "LLM API"}, {"/chat/", "LLM API"}, {"/messages", "LLM API"}, {"/completions", "LLM API"},
	{"/embeddings", "LLM API"}, {"/images/", "LLM API"}, {"/rerank", "LLM API"}, {"/audio/", "LLM API"},
	{"/models", "LLM API"}, {"/responses", "LLM API"}, {"/files", "LLM API"}, {"/batches", "LLM API"},
	{"/openai/", "LLM API"},
	{"/key/", "Key management"}, {"/team/", "Team management"}, {"/user/", "User management"},
	{"/organization/", "Organization management"}, {"/customer/", "Customer management"}, {"/end_user/", "Customer management"},
	{"/budget/", "Budget management"}, {"/tag/", "Tag management"}, {"/access_group/", "Model access groups"},
	{"/model/", "Model management"}, {"/model_group/", "Model management"},
	{"/spend/", "Spend reporting"}, {"/global/", "Spend reporting"}, {"/audit", "Audit"},
	{"/health", "Health"}, {"/sso/", "Console sign-in"}, {"/ui", "Console"},
}

// openAPIPublic are the routes that need no credential.
var openAPIPublic = map[string]bool{
	"/health/liveliness": true, "/health/liveness": true, "/health/readiness": true,
	"/sso/config": true, "/sso/login": true, "/sso/callback": true, "/sso/callback/{provider}": true,
	"/ui": true, "/ui/": true, "/": true,
}

var pathParamRE = regexp.MustCompile(`\{([A-Za-z0-9_]+)(\.\.\.)?\}`)

// openAPIDoc builds the OpenAPI 3.0 description from the registered routes. It states what is certain from
// the route table — paths, methods, path parameters, authentication — and deliberately keeps request and
// response bodies generic rather than publishing schemas nobody verifies.
func openAPIDoc(routes []string) map[string]any {
	paths := map[string]map[string]any{}
	for _, pat := range routes {
		method, path, ok := strings.Cut(pat, " ")
		if !ok { // a pattern without a method serves every method; none of ours does
			continue
		}
		path = strings.TrimSuffix(path, "{$}")
		if path == "" {
			path = "/"
		}
		path = pathParamRE.ReplaceAllString(path, "{$1}")
		tag := "Gateway administration"
		for _, t := range openAPITags {
			if strings.HasPrefix(path, t.prefix) {
				tag = t.tag
				break
			}
		}
		op := map[string]any{
			"tags":        []string{tag},
			"operationId": strings.ToLower(method) + strings.NewReplacer("/", "_", "{", "", "}", "", ".", "_").Replace(path),
			"responses": map[string]any{
				"200":     map[string]any{"description": "OK"},
				"default": map[string]any{"description": "Error", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}},
			},
		}
		if !openAPIPublic[path] {
			op["security"] = []any{map[string]any{"bearerAuth": []string{}}}
		} else {
			op["security"] = []any{}
		}
		var params []any
		for _, m := range pathParamRE.FindAllStringSubmatch(path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		if params != nil {
			op["parameters"] = params
		}
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
			op["requestBody"] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": true}}}}
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][strings.ToLower(method)] = op
	}
	tagSet := map[string]bool{}
	for _, item := range paths {
		for _, op := range item {
			tagSet[op.(map[string]any)["tags"].([]string)[0]] = true
		}
	}
	tags := make([]any, 0, len(tagSet))
	names := make([]string, 0, len(tagSet))
	for t := range tagSet {
		names = append(names, t)
	}
	sort.Strings(names)
	for _, t := range names {
		tags = append(tags, map[string]any{"name": t})
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title": "stllm gateway", "version": Version,
			"description": "Generated from the gateway's route table. Paths, methods, path parameters and authentication are exact; request and response bodies are not described here (management routes follow LiteLLM's proxy API, the LLM API follows the OpenAI and Anthropic wire formats).",
		},
		"paths": paths,
		"tags":  tags,
		"components": map[string]any{
			"securitySchemes": map[string]any{"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "description": "Virtual key, master key, IdP-issued JWT or console session"}},
			"schemas": map[string]any{"Error": map[string]any{"type": "object", "properties": map[string]any{"error": map[string]any{"type": "object", "properties": map[string]any{
				"message": map[string]any{"type": "string"}, "type": map[string]any{"type": "string"},
				"code": map[string]any{"type": "string", "nullable": true}, "param": map[string]any{"type": "string", "nullable": true}}}}}},
		},
	}
}

// openAPI serves the description to any authenticated management reader. It lists route names only, but the
// route table of a gateway is still nothing an anonymous caller needs.
func (a *App) openAPI(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	var routes []string
	if p := a.routes.Load(); p != nil {
		routes = *p
	}
	writeJSON(w, 200, openAPIDoc(routes))
	return nil
}
