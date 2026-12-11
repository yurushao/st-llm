package config

import (
	"fmt"
	"regexp"
	"strings"
)

// VectorStores configures gateway-managed vector stores (self-hosted vector databases behind
// /v1/vector_stores, /v1/rag/* and file_search retrieval in chat / responses).
type VectorStores struct {
	// Backends declared in the configuration file (trusted: their addresses are not held to the SSRF policy
	// of the management API). More can be registered at runtime through /vector_store/backends.
	Backends []VectorBackend `yaml:"backends"`
	// MaxFileMB caps the text of one ingested file (default 20).
	MaxFileMB int `yaml:"max_file_mb"`
	// MaxChunksPerFile caps the chunks of one ingested file (default 4000).
	MaxChunksPerFile int `yaml:"max_chunks_per_file"`
	// EmbeddingBatch is the number of chunks per embedding call at ingestion (default 64).
	EmbeddingBatch int `yaml:"embedding_batch_size"`
	// MaxStoresPerOwner caps the gateway-managed stores of one tenant scope (default 200).
	MaxStoresPerOwner int `yaml:"max_stores_per_owner"`
	// MaxFilesPerStore caps the files of one store (default 10000).
	MaxFilesPerStore int `yaml:"max_files_per_store"`
	// RAGMaxResults is the default number of chunks retrieved per store for file_search retrieval in chat /
	// responses (default 8; a tool's max_num_results overrides it up to 50).
	RAGMaxResults int `yaml:"rag_max_results"`
	// RAGMaxContextTokens caps the estimated tokens of the retrieved context injected into one request
	// (default 4000).
	RAGMaxContextTokens int `yaml:"rag_max_context_tokens"`
	// RAGOnBlockedChunk decides what a retrieved chunk refused by a guardrail does: "drop" (default: the chunk
	// is left out and the request continues) or "block" (the request is refused with 400).
	RAGOnBlockedChunk string `yaml:"rag_on_blocked_chunk"`
}

// VectorBackend is one vector database connection.
type VectorBackend struct {
	Name string `yaml:"name"`
	// Type: opensearch | elasticsearch | milvus | pgvector.
	Type string `yaml:"type"`
	// APIBase: http(s) base URL (OpenSearch, Elasticsearch, Milvus REST) or postgres://user@host:port/db
	// (pgvector; only the sslmode parameter is accepted, the password goes in `password`).
	APIBase  string `yaml:"api_base"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	APIKey   string `yaml:"api_key"` // Elasticsearch API key / Milvus token
	// Index: index (OpenSearch / Elasticsearch), collection (Milvus) or table (pgvector).
	Index    string `yaml:"index"`
	Database string `yaml:"database"` // Milvus database
	// Dimensions of the embedding model's vectors.
	Dimensions int `yaml:"dimensions"`
	// EmbeddingModel is the gateway model group stores on this backend embed with by default.
	EmbeddingModel string `yaml:"embedding_model"`
	// TimeoutSeconds of one backend call (default 30).
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

var vectorBackendName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)

// ValidVectorBackendName reports whether a backend name is acceptable.
func ValidVectorBackendName(s string) bool { return vectorBackendName.MatchString(s) }

func (c *Config) applyVectorStoreDefaults() {
	v := &c.VectorStores
	if v.MaxFileMB <= 0 {
		v.MaxFileMB = 20
	}
	if v.MaxChunksPerFile <= 0 {
		v.MaxChunksPerFile = 4000
	}
	if v.EmbeddingBatch <= 0 {
		v.EmbeddingBatch = 64
	}
	if v.MaxStoresPerOwner <= 0 {
		v.MaxStoresPerOwner = 200
	}
	if v.MaxFilesPerStore <= 0 {
		v.MaxFilesPerStore = 10000
	}
	if v.RAGMaxResults <= 0 {
		v.RAGMaxResults = 8
	}
	if v.RAGMaxResults > 50 {
		v.RAGMaxResults = 50
	}
	if v.RAGMaxContextTokens <= 0 {
		v.RAGMaxContextTokens = 4000
	}
	if v.RAGOnBlockedChunk == "" {
		v.RAGOnBlockedChunk = "drop"
	}
}

func (c *Config) validateVectorStores() error {
	v := &c.VectorStores
	if v.RAGOnBlockedChunk != "drop" && v.RAGOnBlockedChunk != "block" {
		return fmt.Errorf("vector_stores.rag_on_blocked_chunk 只能是 drop 或 block")
	}
	seen := map[string]bool{}
	for i, b := range v.Backends {
		where := fmt.Sprintf("vector_stores.backends[%d]", i)
		if !ValidVectorBackendName(b.Name) {
			return fmt.Errorf("%s.name 无效 (字母、数字、_ . -, 最长 64)", where)
		}
		if seen[b.Name] {
			return fmt.Errorf("%s.name 重复: %s", where, b.Name)
		}
		seen[b.Name] = true
		switch strings.ToLower(b.Type) {
		case "opensearch", "elasticsearch", "milvus", "pgvector":
		default:
			return fmt.Errorf("%s.type 只能是 opensearch、elasticsearch、milvus 或 pgvector", where)
		}
		if strings.TrimSpace(b.APIBase) == "" || strings.TrimSpace(b.Index) == "" {
			return fmt.Errorf("%s 需要 api_base 与 index", where)
		}
		if b.Dimensions <= 0 {
			return fmt.Errorf("%s.dimensions 必须大于 0", where)
		}
		if strings.TrimSpace(b.EmbeddingModel) == "" {
			return fmt.Errorf("%s.embedding_model 不能为空", where)
		}
	}
	return nil
}
