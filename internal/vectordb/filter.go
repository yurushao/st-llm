package vectordb

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// Filter is an OpenAI vector store attribute filter: a comparison ({"type": "eq", "key": "lang", "value":
// "zh"}) or a compound ({"type": "and", "filters": [...]}). Values are strings, numbers or booleans; "in" and
// "nin" take a list of them.
type Filter struct {
	Op      string   // eq ne gt gte lt lte in nin | and or
	Key     string   // comparisons
	Value   any      // string, float64, bool; []any for in / nin
	Filters []Filter // compounds
}

const (
	maxFilterDepth = 8
	maxFilterNodes = 64
	maxFilterList  = 100
	maxFilterStr   = 512
)

// keyPattern restricts attribute names to what every backend can address without quoting games: a dot would
// create a path in OpenSearch, a quote would end a Milvus or SQL literal.
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,64}$`)

// ValidKey reports whether an attribute name is acceptable.
func ValidKey(k string) bool { return keyPattern.MatchString(k) }

// ParseFilter validates the JSON value of a request's "filters" field (nil = no filter).
func ParseFilter(v any) (*Filter, error) {
	if v == nil {
		return nil, nil
	}
	nodes := 0
	f, err := parseFilter(v, 0, &nodes)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func scalar(v any) (any, bool) {
	switch t := v.(type) {
	case string:
		if len(t) > maxFilterStr {
			return nil, false
		}
		return t, true
	case bool:
		return t, true
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	}
	return nil, false
}

func parseFilter(v any, depth int, nodes *int) (Filter, error) {
	*nodes++
	if depth > maxFilterDepth || *nodes > maxFilterNodes {
		return Filter{}, errors.New("filters 嵌套过深或条件过多")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Filter{}, errors.New("filters 必须是对象")
	}
	op, _ := m["type"].(string)
	switch op {
	case "and", "or":
		list, ok := m["filters"].([]any)
		if !ok || len(list) == 0 {
			return Filter{}, fmt.Errorf("filters.%s 需要非空的 filters 数组", op)
		}
		f := Filter{Op: op}
		for _, e := range list {
			sub, err := parseFilter(e, depth+1, nodes)
			if err != nil {
				return Filter{}, err
			}
			f.Filters = append(f.Filters, sub)
		}
		return f, nil
	case "eq", "ne", "gt", "gte", "lt", "lte", "in", "nin":
		key, _ := m["key"].(string)
		if !ValidKey(key) {
			return Filter{}, fmt.Errorf("filters.key 无效 (1-64 个字母、数字、_ 或 -): %q", truncateStr(key, 64))
		}
		f := Filter{Op: op, Key: key}
		if op == "in" || op == "nin" {
			list, ok := m["value"].([]any)
			if !ok || len(list) == 0 || len(list) > maxFilterList {
				return Filter{}, fmt.Errorf("filters.%s 的 value 必须是 1-%d 个元素的数组", op, maxFilterList)
			}
			vals := make([]any, 0, len(list))
			for _, e := range list {
				s, ok := scalar(e)
				if !ok {
					return Filter{}, errors.New("filters.value 只能是字符串、数字或布尔值")
				}
				vals = append(vals, s)
			}
			f.Value = vals
			return f, nil
		}
		s, ok := scalar(m["value"])
		if !ok {
			return Filter{}, errors.New("filters.value 只能是字符串、数字或布尔值")
		}
		if _, isNum := s.(float64); !isNum && op != "eq" && op != "ne" {
			if _, isStr := s.(string); !isStr {
				return Filter{}, fmt.Errorf("filters.%s 只能比较数字或字符串", op)
			}
		}
		f.Value = s
		return f, nil
	}
	return Filter{}, fmt.Errorf("filters.type 不支持: %q", truncateStr(op, 32))
}

// Match evaluates the filter against a set of attributes (used by tests and by backends that cannot express
// a construct natively).
func (f *Filter) Match(attrs map[string]any) bool {
	if f == nil {
		return true
	}
	switch f.Op {
	case "and":
		for i := range f.Filters {
			if !f.Filters[i].Match(attrs) {
				return false
			}
		}
		return true
	case "or":
		for i := range f.Filters {
			if f.Filters[i].Match(attrs) {
				return true
			}
		}
		return false
	}
	have, ok := scalar(attrs[f.Key])
	switch f.Op {
	case "eq":
		return ok && have == f.Value
	case "ne":
		return !ok || have != f.Value
	case "in", "nin":
		found := false
		for _, v := range f.Value.([]any) {
			if ok && have == v {
				found = true
				break
			}
		}
		return found == (f.Op == "in")
	}
	if !ok {
		return false
	}
	c, comparable := compare(have, f.Value)
	if !comparable {
		return false
	}
	switch f.Op {
	case "gt":
		return c > 0
	case "gte":
		return c >= 0
	case "lt":
		return c < 0
	case "lte":
		return c <= 0
	}
	return false
}

func compare(a, b any) (int, bool) {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		if !ok {
			return 0, false
		}
		switch {
		case x < y:
			return -1, true
		case x > y:
			return 1, true
		}
		return 0, true
	case string:
		y, ok := b.(string)
		if !ok {
			return 0, false
		}
		switch {
		case x < y:
			return -1, true
		case x > y:
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
