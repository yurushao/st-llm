package config

import (
	"strings"
	"testing"
)

func TestVectorStoresSection(t *testing.T) {
	base := "general: { master_key: sk-test-0123456789 }\nmodel_list:\n  - model_name: embed\n    params: { model: custom/e, api_base: http://127.0.0.1:1/v1 }\n"
	cfg, err := Parse([]byte(base + "vector_stores:\n  backends:\n    - { name: kb, type: OpenSearch, api_base: http://h:9200, index: kb, dimensions: 64, embedding_model: embed }\n"))
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.VectorStores
	if len(v.Backends) != 1 || v.MaxFileMB != 20 || v.RAGMaxResults != 8 || v.RAGOnBlockedChunk != "drop" || v.EmbeddingBatch != 64 {
		t.Fatalf("defaults: %+v", v)
	}
	for _, bad := range []string{
		"    - { name: kb, type: faiss, api_base: http://h, index: kb, dimensions: 64, embedding_model: embed }\n",
		"    - { name: kb, type: milvus, api_base: http://h, index: kb, dimensions: 0, embedding_model: embed }\n",
		"    - { name: 'bad name', type: milvus, api_base: http://h, index: kb, dimensions: 4, embedding_model: embed }\n",
		"    - { name: kb, type: milvus, api_base: http://h, index: kb, dimensions: 4 }\n",
		"    - { name: kb, type: milvus, api_base: http://h, index: kb, dimensions: 4, embedding_model: e }\n    - { name: kb, type: milvus, api_base: http://h, index: kb, dimensions: 4, embedding_model: e }\n",
	} {
		if _, err := Parse([]byte(base + "vector_stores:\n  backends:\n" + bad)); err == nil {
			t.Fatalf("accepted: %s", bad)
		}
	}
	if _, err := Parse([]byte(base + "vector_stores:\n  rag_on_blocked_chunk: ignore\n")); err == nil || !strings.Contains(err.Error(), "rag_on_blocked_chunk") {
		t.Fatalf("rag_on_blocked_chunk: %v", err)
	}
}
