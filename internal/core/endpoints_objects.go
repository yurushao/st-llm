package core

// Endpoints of the object-style and auxiliary OpenAI-compatible APIs (provider package maps them to URLs; the
// sub-resources of each go through provider.Call.Path).
const (
	EndpointVideos          = "videos"           // /videos (create, retrieve, delete, content, remix, edits, extensions)
	EndpointVectorStores    = "vector_stores"    // /vector_stores (CRUD, search, files, file_batches)
	EndpointFineTuning      = "fine_tuning"      // /fine_tuning/jobs (create, retrieve, cancel, events, checkpoints)
	EndpointAssistants      = "assistants"       // /assistants
	EndpointThreads         = "threads"          // /threads (threads, messages, runs)
	EndpointContainers      = "containers"       // /containers (CRUD, files)
	EndpointModerations     = "moderations"      // POST /moderations
	EndpointOCR             = "ocr"              // POST /ocr (Mistral OCR shape)
	EndpointSearch          = "search"           // POST /search (Perplexity Search shape, what LiteLLM's /v1/search returns)
	EndpointImageVariations = "image_variations" // POST /images/variations (multipart)
	EndpointTranslation     = "translations"     // POST /audio/translations (multipart)
	EndpointEvals           = "evals"            // /evals (CRUD, runs, output items; OpenAI Evals API)
	EndpointSkills          = "skills"           // /skills (Anthropic Skills API: CRUD, versions)
)

// Deployment modes that serve only their own endpoint family (LiteLLM's names).
const (
	ModeVideo      = "video_generation"
	ModeModeration = "moderation"
	ModeOCR        = "ocr"
	ModeSearch     = "search"
)
