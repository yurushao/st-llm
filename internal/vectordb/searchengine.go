package vectordb

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
)

// OpenSearch (k-NN plugin, Lucene HNSW, cosinesimil) and Elasticsearch 8 (dense_vector, cosine) over their
// HTTP APIs. Both score a cosine match as (1 + cos) / 2, converted back to cos here.
//
// Document layout: scope, store_id, file_id (keyword), filename (keyword), chunk (integer), text (text),
// attributes (stored, not indexed: returned as written), and the attributes once more by type —
// attr_s.<key> (keyword), attr_n.<key> (double), attr_b.<key> (boolean) — so that tenants sharing an index
// never collide on the mapping of an attribute name (a string "year" of one tenant and a numeric "year" of
// another land in different fields) and comparisons are typed.
type searchEngine struct {
	cfg    Config
	kind   string
	base   string
	client *http.Client
	hdr    http.Header
}

func newSearchEngine(cfg Config) (*searchEngine, error) {
	base, err := httpBase(cfg.URL)
	if err != nil {
		return nil, err
	}
	hdr := http.Header{}
	switch {
	case cfg.APIKey != "" && cfg.Kind == KindElasticsearch:
		hdr.Set("Authorization", "ApiKey "+cfg.APIKey)
	case cfg.APIKey != "":
		hdr.Set("Authorization", "Bearer "+cfg.APIKey)
	case cfg.Username != "":
		hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+cfg.Password)))
	}
	return &searchEngine{cfg: cfg, kind: cfg.Kind, base: base, client: httpClient(cfg), hdr: hdr}, nil
}

func (s *searchEngine) Kind() string { return s.kind }
func (s *searchEngine) Close() error { s.client.CloseIdleConnections(); return nil }

func (s *searchEngine) url(path string, q url.Values) string {
	u := s.base + "/" + url.PathEscape(s.cfg.Index) + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

func (s *searchEngine) Ping(ctx context.Context) error {
	var info map[string]any
	if _, err := doJSON(ctx, s.client, s.kind, http.MethodGet, s.base+"/", s.hdr, nil, &info); err != nil {
		return err
	}
	v, _ := info["version"].(map[string]any)
	dist := str(v["distribution"])
	if s.kind == KindOpenSearch && dist != "opensearch" {
		return &Error{Backend: s.kind, Msg: "服务端不是 OpenSearch (version.distribution=" + truncateStr(dist, 32) + ")"}
	}
	if s.kind == KindElasticsearch && dist == "opensearch" {
		return &Error{Backend: s.kind, Msg: "服务端是 OpenSearch, 请把类型设为 opensearch"}
	}
	return nil
}

func (s *searchEngine) mapping() map[string]any {
	vec := map[string]any{"type": "dense_vector", "dims": s.cfg.Dimensions, "index": true, "similarity": "cosine"}
	if s.kind == KindOpenSearch {
		vec = map[string]any{"type": "knn_vector", "dimension": s.cfg.Dimensions,
			"method": map[string]any{"name": "hnsw", "space_type": "cosinesimil", "engine": "lucene"}}
	}
	return map[string]any{
		"dynamic_templates": []any{
			map[string]any{"attr_s": map[string]any{"path_match": "attr_s.*", "mapping": map[string]any{"type": "keyword"}}},
			map[string]any{"attr_n": map[string]any{"path_match": "attr_n.*", "mapping": map[string]any{"type": "double"}}},
			map[string]any{"attr_b": map[string]any{"path_match": "attr_b.*", "mapping": map[string]any{"type": "boolean"}}},
		},
		"properties": map[string]any{
			"scope":      map[string]any{"type": "keyword"},
			"store_id":   map[string]any{"type": "keyword"},
			"file_id":    map[string]any{"type": "keyword"},
			"filename":   map[string]any{"type": "keyword"},
			"chunk":      map[string]any{"type": "integer"},
			"text":       map[string]any{"type": "text"},
			"attributes": map[string]any{"type": "object", "enabled": false},
			"embedding":  vec,
		},
	}
}

func (s *searchEngine) Ensure(ctx context.Context) error {
	var m map[string]any
	st, err := doJSON(ctx, s.client, s.kind, http.MethodGet, s.url("/_mapping", nil), s.hdr, nil, &m)
	if err == nil {
		return s.checkDims(m)
	}
	if st != http.StatusNotFound {
		return err
	}
	body := map[string]any{"mappings": s.mapping(),
		"settings": map[string]any{"index": map[string]any{"mapping": map[string]any{"total_fields": map[string]any{"limit": 5000}}}}}
	if s.kind == KindOpenSearch {
		body["settings"].(map[string]any)["index"].(map[string]any)["knn"] = true
	}
	st, err = doJSON(ctx, s.client, s.kind, http.MethodPut, s.url("", nil), s.hdr, body, nil)
	if err != nil {
		var be *Error
		if st == http.StatusBadRequest && errors.As(err, &be) && bytes.Contains([]byte(be.Msg), []byte("already_exists")) {
			return nil // created concurrently by another replica
		}
		return err
	}
	return nil
}

// checkDims verifies that an existing index has a vector field of the configured dimension.
func (s *searchEngine) checkDims(m map[string]any) error {
	for _, idx := range m {
		props, _ := digMap(idx, "mappings", "properties")
		emb, _ := props["embedding"].(map[string]any)
		if emb == nil {
			return &Error{Backend: s.kind, Msg: "索引 " + s.cfg.Index + " 已存在但没有 embedding 向量字段 (不是网关创建的索引)"}
		}
		d := num(emb["dims"])
		if s.kind == KindOpenSearch {
			d = num(emb["dimension"])
		}
		if int(d) != s.cfg.Dimensions {
			return &Error{Backend: s.kind, Msg: fmt.Sprintf("索引 %s 的向量维度是 %d, 与配置的 %d 不一致", s.cfg.Index, int(d), s.cfg.Dimensions)}
		}
		if _, ok := props["scope"]; !ok {
			return &Error{Backend: s.kind, Msg: "索引 " + s.cfg.Index + " 缺少 scope 字段 (不是网关创建的索引)"}
		}
	}
	return nil
}

func digMap(v any, path ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	for _, p := range path {
		if !ok {
			return nil, false
		}
		m, ok = m[p].(map[string]any)
	}
	return m, ok
}

func typedAttrs(attrs map[string]any) (sAttrs, nAttrs, bAttrs map[string]any) {
	sAttrs, nAttrs, bAttrs = map[string]any{}, map[string]any{}, map[string]any{}
	for k, v := range attrs {
		if !ValidKey(k) {
			continue
		}
		sv, ok := scalar(v)
		if !ok {
			continue
		}
		switch t := sv.(type) {
		case string:
			sAttrs[k] = t
		case float64:
			nAttrs[k] = t
		case bool:
			bAttrs[k] = t
		}
	}
	return
}

func (s *searchEngine) Upsert(ctx context.Context, docs []Doc) error {
	if len(docs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range docs {
		d := &docs[i]
		if len(d.Vector) != s.cfg.Dimensions {
			return &Error{Backend: s.kind, Msg: fmt.Sprintf("向量维度 %d 与索引的 %d 不一致", len(d.Vector), s.cfg.Dimensions)}
		}
		sa, na, ba := typedAttrs(d.Attributes)
		attrs := d.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		_ = enc.Encode(map[string]any{"index": map[string]any{"_index": s.cfg.Index, "_id": d.ID()}})
		_ = enc.Encode(map[string]any{
			"scope": d.Scope, "store_id": d.StoreID, "file_id": d.FileID, "filename": d.Filename, "chunk": d.Chunk,
			"text": d.Text, "attributes": attrs, "attr_s": sa, "attr_n": na, "attr_b": ba, "embedding": normalize(d.Vector),
		})
	}
	var out struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  any `json:"error"`
		} `json:"items"`
	}
	hdr := s.hdr.Clone()
	hdr.Set("Content-Type", "application/x-ndjson")
	if _, err := doJSON(ctx, s.client, s.kind, http.MethodPost, s.base+"/_bulk?refresh=true", hdr, buf.Bytes(), &out); err != nil {
		return err
	}
	if out.Errors {
		for _, it := range out.Items {
			for _, r := range it {
				if r.Error != nil {
					b, _ := json.Marshal(r.Error)
					return &Error{Backend: s.kind, Status: r.Status, Msg: "写入失败: " + excerpt(b)}
				}
			}
		}
		return &Error{Backend: s.kind, Msg: "写入失败"}
	}
	return nil
}

// scopeFilter is the mandatory tenant / store restriction of every query and delete.
func scopeFilter(scope, storeID, fileID string) []any {
	f := []any{
		map[string]any{"term": map[string]any{"scope": scope}},
		map[string]any{"term": map[string]any{"store_id": storeID}},
	}
	if fileID != "" {
		f = append(f, map[string]any{"term": map[string]any{"file_id": fileID}})
	}
	return f
}

func typedField(key string, v any) string {
	switch v.(type) {
	case float64:
		return "attr_n." + key
	case bool:
		return "attr_b." + key
	}
	return "attr_s." + key
}

// esFilter translates an attribute filter into a bool query clause.
func esFilter(f *Filter) map[string]any {
	switch f.Op {
	case "and", "or":
		subs := make([]any, 0, len(f.Filters))
		for i := range f.Filters {
			subs = append(subs, esFilter(&f.Filters[i]))
		}
		if f.Op == "and" {
			return map[string]any{"bool": map[string]any{"filter": subs}}
		}
		return map[string]any{"bool": map[string]any{"should": subs, "minimum_should_match": 1}}
	case "eq":
		return map[string]any{"term": map[string]any{typedField(f.Key, f.Value): f.Value}}
	case "ne":
		return map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"term": map[string]any{typedField(f.Key, f.Value): f.Value}}}}}
	case "in", "nin":
		byField := map[string][]any{}
		for _, v := range f.Value.([]any) {
			fld := typedField(f.Key, v)
			byField[fld] = append(byField[fld], v)
		}
		fields := make([]string, 0, len(byField))
		for k := range byField {
			fields = append(fields, k)
		}
		sort.Strings(fields)
		should := make([]any, 0, len(fields))
		for _, fld := range fields {
			should = append(should, map[string]any{"terms": map[string]any{fld: byField[fld]}})
		}
		in := map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
		if f.Op == "in" {
			return in
		}
		return map[string]any{"bool": map[string]any{"must_not": []any{in}}}
	}
	// gt gte lt lte
	return map[string]any{"range": map[string]any{typedField(f.Key, f.Value): map[string]any{f.Op: f.Value}}}
}

func (s *searchEngine) Search(ctx context.Context, q Query) ([]Hit, error) {
	if q.Scope == "" || q.StoreID == "" {
		return nil, errors.New("vectordb: search without scope")
	}
	if len(q.Vector) != s.cfg.Dimensions {
		return nil, &Error{Backend: s.kind, Msg: fmt.Sprintf("查询向量维度 %d 与索引的 %d 不一致", len(q.Vector), s.cfg.Dimensions)}
	}
	k := max(q.TopK, 1)
	filters := scopeFilter(q.Scope, q.StoreID, "")
	if q.Filter != nil {
		filters = append(filters, esFilter(q.Filter))
	}
	filter := map[string]any{"bool": map[string]any{"filter": filters}}
	vec := normalize(q.Vector)
	body := map[string]any{"size": k, "_source": []string{"file_id", "filename", "chunk", "text", "attributes", "scope", "store_id"}}
	if s.kind == KindOpenSearch {
		body["query"] = map[string]any{"knn": map[string]any{"embedding": map[string]any{"vector": vec, "k": k, "filter": filter}}}
	} else {
		body["knn"] = map[string]any{"field": "embedding", "query_vector": vec, "k": k, "num_candidates": max(100, k*10), "filter": filter}
	}
	var out struct {
		Hits struct {
			Hits []struct {
				Score  json.Number    `json:"_score"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if _, err := doJSON(ctx, s.client, s.kind, http.MethodPost, s.url("/_search", nil), s.hdr, body, &out); err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(out.Hits.Hits))
	for _, h := range out.Hits.Hits {
		src := h.Source
		// Defence in depth: the backend applied the scope filter; a document of another scope or store is a
		// backend malfunction and is never returned.
		if str(src["scope"]) != q.Scope || str(src["store_id"]) != q.StoreID {
			continue
		}
		raw, _ := h.Score.Float64()
		score := clip01(2*raw - 1)
		if score < q.MinScore {
			continue
		}
		attrs, _ := src["attributes"].(map[string]any)
		hits = append(hits, Hit{FileID: str(src["file_id"]), Filename: str(src["filename"]), Chunk: int(num(src["chunk"])),
			Text: str(src["text"]), Score: score, Attributes: attrs})
	}
	return hits, nil
}

func (s *searchEngine) Delete(ctx context.Context, scope, storeID, fileID string) error {
	if scope == "" || storeID == "" {
		return errors.New("vectordb: delete without scope")
	}
	body := map[string]any{"query": map[string]any{"bool": map[string]any{"filter": scopeFilter(scope, storeID, fileID)}}}
	q := url.Values{"refresh": {"true"}, "conflicts": {"proceed"}}
	st, err := doJSON(ctx, s.client, s.kind, http.MethodPost, s.url("/_delete_by_query", q), s.hdr, body, nil)
	if st == http.StatusNotFound {
		return nil // the index does not exist: nothing to delete
	}
	return err
}
