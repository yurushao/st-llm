package vectordb

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"stllm/internal/convert"
)

func TestChunkTextCJKAndLimits(t *testing.T) {
	zh := strings.Repeat("保修政策规定整机保修一年。退货需在七天内提出申请！", 40) // 25 CJK runes per sentence pair
	en := strings.Repeat("The warranty covers one year of parts and labour. ", 30)
	mixed := zh + "\n\n" + en + "\n" + string([]byte{0xff, 0xfe}) + "尾巴"
	for _, c := range []struct {
		text             string
		max, overlap     int
		wantMore, wantMx int
	}{{zh, 100, 20, 5, 100}, {en, 100, 0, 3, 100}, {mixed, 200, 50, 4, 200}, {"短文本", 100, 50, 1, 100}} {
		chunks := ChunkText(c.text, c.max, c.overlap)
		if len(chunks) < c.wantMore && c.wantMore > 1 || len(chunks) == 0 {
			t.Fatalf("chunks: %d", len(chunks))
		}
		for i, ch := range chunks {
			if !utf8.ValidString(ch.Text) || strings.ContainsRune(ch.Text, 0xFFFD) && !strings.Contains(c.text, string([]byte{0xff})) {
				t.Fatalf("chunk %d not valid UTF-8: %q", i, ch.Text)
			}
			if n := convert.EstimateTokens(ch.Text); n > int64(c.wantMx) || n != ch.Tokens {
				t.Fatalf("chunk %d has %d tokens (max %d, recorded %d)", i, n, c.wantMx, ch.Tokens)
			}
			if ch.Index != i || strings.TrimSpace(ch.Text) != ch.Text || ch.Text == "" {
				t.Fatalf("chunk %d: %+v", i, ch)
			}
		}
	}
	// every sentence of the source survives in some chunk (no text is lost at cuts)
	chunks := ChunkText(zh, 100, 20)
	joined := ""
	for _, ch := range chunks {
		joined += ch.Text
	}
	for _, r := range zh {
		if !strings.ContainsRune(joined, r) {
			t.Fatalf("rune %q lost", r)
		}
	}
	// cuts prefer sentence ends
	ends := 0
	for _, ch := range chunks[:len(chunks)-1] {
		if strings.HasSuffix(ch.Text, "。") || strings.HasSuffix(ch.Text, "！") {
			ends++
		}
	}
	if ends < len(chunks)-2 {
		t.Fatalf("cuts ignore sentence ends: %d of %d", ends, len(chunks)-1)
	}
	// overlap: consecutive chunks share text
	if !strings.Contains(chunks[1].Text, chunks[0].Text[len(chunks[0].Text)-9:]) {
		t.Fatalf("no overlap between %q and %q", chunks[0].Text, chunks[1].Text)
	}
	// a long run without any boundary is still cut, at rune boundaries
	long := ChunkText(strings.Repeat("字", 1000), 128, 0)
	if len(long) != 8 || utf8.RuneCountInString(long[0].Text) != 128 {
		t.Fatalf("hard cuts: %d %d", len(long), utf8.RuneCountInString(long[0].Text))
	}
	if got := ChunkText("   \n\n  ", 100, 10); len(got) != 0 {
		t.Fatalf("blank: %v", got)
	}
}

func TestParseFilterRejects(t *testing.T) {
	for _, v := range []any{
		"x", map[string]any{"type": "eq", "key": "a.b", "value": 1}, map[string]any{"type": "eq", "key": `a"`, "value": 1},
		map[string]any{"type": "like", "key": "a", "value": 1}, map[string]any{"type": "gt", "key": "a", "value": true},
		map[string]any{"type": "in", "key": "a", "value": []any{}}, map[string]any{"type": "and", "filters": []any{}},
		map[string]any{"type": "eq", "key": "a", "value": map[string]any{"$ne": 1}}, map[string]any{"type": "eq", "key": "a", "value": strings.Repeat("x", 600)},
	} {
		if _, err := ParseFilter(v); err == nil {
			t.Fatalf("accepted %v", v)
		}
	}
	deep := map[string]any{"type": "eq", "key": "a", "value": 1}
	for i := 0; i < 12; i++ {
		deep = map[string]any{"type": "and", "filters": []any{deep}}
	}
	if _, err := ParseFilter(deep); err == nil {
		t.Fatal("accepted a deeply nested filter")
	}
}

func TestBackendQueryEscaping(t *testing.T) {
	f, err := ParseFilter(map[string]any{"type": "or", "filters": []any{
		map[string]any{"type": "eq", "key": "lang", "value": `zh" or scope != "x`},
		map[string]any{"type": "nin", "key": "tag", "value": []any{"a\\", 3.0, true}},
		map[string]any{"type": "gt", "key": "year", "value": 2020.0},
	}})
	if err != nil {
		t.Fatal(err)
	}
	m := milvusFilter(f)
	if !strings.Contains(m, `attributes["lang"] == "zh\" or scope != \"x"`) || !strings.Contains(m, `attributes["tag"] not in ["a\\", 3, true]`) {
		t.Fatalf("milvus: %s", m)
	}
	if s := milvusScope(`team:"a`, "vs", ""); s != `scope == "team:\"a" and store_id == "vs"` {
		t.Fatalf("milvus scope: %s", s)
	}
	var args []any
	sql := pgFilter(f, &args)
	if strings.Contains(sql, "zh") || strings.Contains(sql, "year") || len(args) != 6 {
		t.Fatalf("pg filter inlines values: %s %v", sql, args)
	}
	// typed fields keep a string and a number attribute of the same name apart
	es := esFilter(f)
	b := string(jsonOfTest(es))
	if !strings.Contains(b, `"attr_s.lang"`) || !strings.Contains(b, `"attr_n.year"`) || !strings.Contains(b, `"attr_b.tag"`) {
		t.Fatalf("es: %s", b)
	}
}

func TestConnectionHardening(t *testing.T) {
	for _, u := range []string{"http://u:p@h:9200", "ftp://h", "http://h:9200/?x=1", "h:9200"} {
		if _, err := New(Config{Kind: KindOpenSearch, URL: u, Index: "i", Dimensions: 4}); err == nil {
			t.Fatalf("accepted %s", u)
		}
	}
	for _, u := range []string{"postgres://h/db", "postgres://u:p@h/db", "postgres://u@/db", "postgres://u@h/", "postgres://u@h/db?sslrootcert=/x",
		"postgres://u@h1,h2/db", "postgres://u@%2Ftmp/db", "mysql://u@h/db"} {
		if _, err := New(Config{Kind: KindPgvector, URL: u, Index: "i", Dimensions: 4}); err == nil {
			t.Fatalf("accepted %s", u)
		}
	}
	for _, idx := range []string{"", "Upper", "a b", "a;drop", strings.Repeat("a", 70), "1abc"} {
		if _, err := New(Config{Kind: KindOpenSearch, URL: "http://h", Index: idx, Dimensions: 4}); err == nil {
			t.Fatalf("accepted index %q", idx)
		}
	}
	if _, err := New(Config{Kind: KindPgvector, URL: "postgres://u@h/db", Index: "a-b", Dimensions: 4}); err == nil {
		t.Fatal("pgvector accepted '-' in a table name")
	}
	// the configured password is the only one used (never PGPASSWORD)
	t.Setenv("PGPASSWORD", "from-env")
	pc, err := pgConnConfig(Config{URL: "postgres://u@h:5432/db?sslmode=disable", Password: ""})
	if err != nil || pc.Password != "" || pc.Host != "h" || pc.DialFunc == nil {
		t.Fatalf("pg config: %v %+v", err, pc)
	}
}

func jsonOfTest(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
