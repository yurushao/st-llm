package provider

import "stllm/internal/core"

// URL paths of the object-style and auxiliary OpenAI-compatible endpoints (see core/endpoints_objects.go).
// Their sub-resources ("/{id}/content", "/{id}/runs" ...) are appended through Call.Path.
func init() {
	for endpoint, path := range map[string]string{
		core.EndpointVideos:          "/videos",
		core.EndpointVectorStores:    "/vector_stores",
		core.EndpointFineTuning:      "/fine_tuning/jobs",
		core.EndpointAssistants:      "/assistants",
		core.EndpointThreads:         "/threads",
		core.EndpointContainers:      "/containers",
		core.EndpointModerations:     "/moderations",
		core.EndpointOCR:             "/ocr",
		core.EndpointSearch:          "/search",
		core.EndpointImageVariations: "/images/variations",
		core.EndpointTranslation:     "/audio/translations",
		core.EndpointEvals:           "/evals",
	} {
		openAIPaths[endpoint] = path
	}
	// Azure OpenAI serves these on its resource-level v1 API ({resource}/openai/v1/...), model in the body.
	for _, endpoint := range []string{core.EndpointVideos, core.EndpointVectorStores, core.EndpointFineTuning, core.EndpointContainers} {
		azureV1Endpoints[endpoint] = true
	}
}

// azureClassicEndpoints are served by Azure OpenAI at the resource level with an api-version query
// ({resource}/openai/assistants?api-version=...): the Assistants API never moved to the v1 surface.
var azureClassicEndpoints = map[string]bool{core.EndpointAssistants: true, core.EndpointThreads: true}
