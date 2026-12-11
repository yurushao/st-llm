package vectordb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Milvus over its RESTful API v2 (/v2/vectordb/...). Authentication is a Bearer token: "user:password" for a
// Milvus instance with authentication on, or a Zilliz Cloud API key. The collection is created by the gateway
// with a fixed schema (VarChar primary key, scope / store_id / file_id / filename / chunk / text, a JSON
// attributes field and a FloatVector with a COSINE index); every search and delete carries a filter
// expression on scope and store_id, and searches ask for Strong consistency so a file is searchable as soon as
// its ingestion returned.
type milvus struct {
	cfg    Config
	base   string
	client *http.Client
	hdr    http.Header
}

func newMilvus(cfg Config) (*milvus, error) {
	base, err := httpBase(cfg.URL)
	if err != nil {
		return nil, err
	}
	if strings.Contains(cfg.Index, "-") {
		return nil, errors.New("Milvus 集合名不能包含 '-'")
	}
	hdr := http.Header{}
	switch {
	case cfg.APIKey != "":
		hdr.Set("Authorization", "Bearer "+cfg.APIKey)
	case cfg.Username != "":
		hdr.Set("Authorization", "Bearer "+cfg.Username+":"+cfg.Password)
	}
	return &milvus{cfg: cfg, base: base, client: httpClient(cfg), hdr: hdr}, nil
}

func (m *milvus) Kind() string { return KindMilvus }
func (m *milvus) Close() error { m.client.CloseIdleConnections(); return nil }

// call posts to a v2 endpoint and decodes {"code", "message", "data"}; a non-zero code is an error.
func (m *milvus) call(ctx context.Context, path string, body map[string]any, data any) error {
	if m.cfg.Database != "" {
		body["dbName"] = m.cfg.Database
	}
	var out struct {
		Code    json.Number     `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if _, err := doJSON(ctx, m.client, KindMilvus, http.MethodPost, m.base+"/v2/vectordb"+path, m.hdr, body, &out); err != nil {
		return err
	}
	if c := out.Code.String(); c != "0" && c != "200" && c != "" {
		code, _ := out.Code.Int64()
		return &Error{Backend: KindMilvus, Status: http.StatusOK, Msg: fmt.Sprintf("code %d: %s", code, excerpt([]byte(out.Message)))}
	}
	if data != nil && len(out.Data) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(out.Data)))
		dec.UseNumber()
		if err := dec.Decode(data); err != nil {
			return &Error{Backend: KindMilvus, Msg: "响应 data 无法解析"}
		}
	}
	return nil
}

func (m *milvus) Ping(ctx context.Context) error {
	return m.call(ctx, "/collections/list", map[string]any{}, nil)
}

func (m *milvus) Ensure(ctx context.Context) error {
	var has struct {
		Has bool `json:"has"`
	}
	if err := m.call(ctx, "/collections/has", map[string]any{"collectionName": m.cfg.Index}, &has); err != nil {
		return err
	}
	if has.Has {
		return m.checkSchema(ctx)
	}
	vc := func(name string, n int) map[string]any {
		return map[string]any{"fieldName": name, "dataType": "VarChar", "elementTypeParams": map[string]any{"max_length": n}}
	}
	schema := map[string]any{
		"autoId": false, "enableDynamicField": false,
		"fields": []any{
			map[string]any{"fieldName": "id", "dataType": "VarChar", "isPrimary": true, "elementTypeParams": map[string]any{"max_length": 64}},
			vc("scope", 256), vc("store_id", 128), vc("file_id", 256), vc("filename", 512),
			map[string]any{"fieldName": "chunk", "dataType": "Int64"},
			vc("text", 65535),
			map[string]any{"fieldName": "attributes", "dataType": "JSON"},
			map[string]any{"fieldName": "embedding", "dataType": "FloatVector", "elementTypeParams": map[string]any{"dim": m.cfg.Dimensions}},
		},
	}
	body := map[string]any{
		"collectionName": m.cfg.Index, "schema": schema,
		"indexParams": []any{
			map[string]any{"fieldName": "embedding", "indexName": "embedding_idx", "metricType": "COSINE", "params": map[string]any{"index_type": "AUTOINDEX"}},
			map[string]any{"fieldName": "scope", "indexName": "scope_idx", "params": map[string]any{"index_type": "INVERTED"}},
			map[string]any{"fieldName": "store_id", "indexName": "store_idx", "params": map[string]any{"index_type": "INVERTED"}},
		},
	}
	if err := m.call(ctx, "/collections/create", body, nil); err != nil {
		var be *Error
		if errors.As(err, &be) && strings.Contains(strings.ToLower(be.Msg), "already exist") {
			return m.checkSchema(ctx)
		}
		return err
	}
	return nil
}

// checkSchema verifies that an existing collection has the gateway's fields and the configured dimension.
func (m *milvus) checkSchema(ctx context.Context) error {
	var d struct {
		Fields []struct {
			Name   string `json:"name"`
			Type   string `json:"type"`
			Params []struct {
				Key   string `json:"key"`
				Value any    `json:"value"`
			} `json:"params"`
		} `json:"fields"`
	}
	if err := m.call(ctx, "/collections/describe", map[string]any{"collectionName": m.cfg.Index}, &d); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, f := range d.Fields {
		seen[f.Name] = true
		if f.Name != "embedding" {
			continue
		}
		for _, p := range f.Params {
			if p.Key == "dim" {
				dim, _ := strconv.Atoi(fmt.Sprint(p.Value))
				if dim != m.cfg.Dimensions {
					return &Error{Backend: KindMilvus, Msg: fmt.Sprintf("集合 %s 的向量维度是 %d, 与配置的 %d 不一致", m.cfg.Index, dim, m.cfg.Dimensions)}
				}
			}
		}
	}
	for _, f := range []string{"scope", "store_id", "file_id", "text", "attributes", "embedding"} {
		if !seen[f] {
			return &Error{Backend: KindMilvus, Msg: "集合 " + m.cfg.Index + " 缺少字段 " + f + " (不是网关创建的集合)"}
		}
	}
	return nil
}

func (m *milvus) Upsert(ctx context.Context, docs []Doc) error {
	if len(docs) == 0 {
		return nil
	}
	rows := make([]any, 0, len(docs))
	for i := range docs {
		d := &docs[i]
		if len(d.Vector) != m.cfg.Dimensions {
			return &Error{Backend: KindMilvus, Msg: fmt.Sprintf("向量维度 %d 与集合的 %d 不一致", len(d.Vector), m.cfg.Dimensions)}
		}
		attrs := d.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		rows = append(rows, map[string]any{"id": d.ID(), "scope": d.Scope, "store_id": d.StoreID, "file_id": d.FileID,
			"filename": truncateStr(d.Filename, 512), "chunk": d.Chunk, "text": d.Text, "attributes": attrs, "embedding": normalize(d.Vector)})
	}
	return m.call(ctx, "/entities/upsert", map[string]any{"collectionName": m.cfg.Index, "data": rows}, nil)
}

// milvusString quotes a string literal for a Milvus boolean expression.
func milvusString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				continue // control characters have no place in an attribute value
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func milvusValue(v any) string {
	switch t := v.(type) {
	case string:
		return milvusString(t)
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return `""`
}

func milvusScope(scope, storeID, fileID string) string {
	e := "scope == " + milvusString(scope) + " and store_id == " + milvusString(storeID)
	if fileID != "" {
		e += " and file_id == " + milvusString(fileID)
	}
	return e
}

var milvusOps = map[string]string{"eq": "==", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}

// milvusFilter translates an attribute filter into a Milvus expression over the JSON attributes field.
func milvusFilter(f *Filter) string {
	switch f.Op {
	case "and", "or":
		parts := make([]string, 0, len(f.Filters))
		for i := range f.Filters {
			parts = append(parts, "("+milvusFilter(&f.Filters[i])+")")
		}
		return strings.Join(parts, " "+f.Op+" ")
	case "in", "nin":
		vals := make([]string, 0)
		for _, v := range f.Value.([]any) {
			vals = append(vals, milvusValue(v))
		}
		op := "in"
		if f.Op == "nin" {
			op = "not in"
		}
		return `attributes["` + f.Key + `"] ` + op + " [" + strings.Join(vals, ", ") + "]"
	}
	return `attributes["` + f.Key + `"] ` + milvusOps[f.Op] + " " + milvusValue(f.Value)
}

func (m *milvus) Search(ctx context.Context, q Query) ([]Hit, error) {
	if q.Scope == "" || q.StoreID == "" {
		return nil, errors.New("vectordb: search without scope")
	}
	if len(q.Vector) != m.cfg.Dimensions {
		return nil, &Error{Backend: KindMilvus, Msg: fmt.Sprintf("查询向量维度 %d 与集合的 %d 不一致", len(q.Vector), m.cfg.Dimensions)}
	}
	expr := milvusScope(q.Scope, q.StoreID, "")
	if q.Filter != nil {
		expr = "(" + expr + ") and (" + milvusFilter(q.Filter) + ")"
	}
	body := map[string]any{
		"collectionName": m.cfg.Index, "data": []any{normalize(q.Vector)}, "annsField": "embedding",
		"filter": expr, "limit": max(q.TopK, 1), "consistencyLevel": "Strong",
		"outputFields": []string{"scope", "store_id", "file_id", "filename", "chunk", "text", "attributes"},
	}
	var rows []map[string]any
	if err := m.call(ctx, "/entities/search", body, &rows); err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(rows))
	for _, r := range rows {
		if str(r["scope"]) != q.Scope || str(r["store_id"]) != q.StoreID {
			continue // defence in depth (see searchEngine.Search)
		}
		score := clip01(num(r["distance"])) // COSINE: the similarity itself
		if score < q.MinScore {
			continue
		}
		attrs, _ := r["attributes"].(map[string]any)
		if s, ok := r["attributes"].(string); ok { // some versions return JSON fields as strings
			_ = json.Unmarshal([]byte(s), &attrs)
		}
		hits = append(hits, Hit{FileID: str(r["file_id"]), Filename: str(r["filename"]), Chunk: int(num(r["chunk"])),
			Text: str(r["text"]), Score: score, Attributes: attrs})
	}
	return hits, nil
}

func (m *milvus) Delete(ctx context.Context, scope, storeID, fileID string) error {
	if scope == "" || storeID == "" {
		return errors.New("vectordb: delete without scope")
	}
	err := m.call(ctx, "/entities/delete", map[string]any{"collectionName": m.cfg.Index, "filter": milvusScope(scope, storeID, fileID)}, nil)
	var be *Error
	if err != nil && errors.As(err, &be) && strings.Contains(strings.ToLower(be.Msg), "collection not found") {
		return nil
	}
	return err
}
