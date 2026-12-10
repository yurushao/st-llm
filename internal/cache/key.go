package cache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"
)

// keyVersion is mixed into every key; bump it when the canonical encoding changes.
const keyVersion = "stllm-cache-v1"

// maxRequestTTL caps the per-request ttl override a client may ask for.
const maxRequestTTL = 30 * 24 * time.Hour

type keyBuf struct{ b []byte }

var keyBufs = sync.Pool{New: func() any { return &keyBuf{b: make([]byte, 0, 8<<10)} }}

// isVolatile reports whether a top-level body field must not influence the cache key.
func isVolatile(k string) bool {
	switch k {
	case "stream", "stream_options", "user", "metadata", "cache", "fallbacks", "tags", "request_id":
		return true
	}
	return false
}

// RequestKey builds the cache key for a request: hex SHA-256 over scope + endpoint + model group + a
// CANONICAL encoding of the body, with the volatile top-level fields "stream", "stream_options", "user",
// "metadata", "cache", "fallbacks", "tags" and "request_id" removed (nested fields of the same name are kept).
//
// scope is e.g. "" (global), "team:<id>" or "key:<hash>" so tenants don't read each other's cached answers.
//
// Canonical means that two bodies that are equal as JSON documents hash the same: object keys are sorted
// recursively and numbers are normalised (1, 1.0, 1e0, int(1), float64(1) and json.Number("1.00") are all
// the same number). The encoding is length-prefixed and type-tagged, hence unambiguous: "1" and 1 differ,
// null differs from an absent field, and array order matters. Values of types that encoding/json does not
// produce (structs, typed slices, ...) are canonicalised through their JSON form.
func RequestKey(scope, endpoint, modelGroup string, body map[string]any) string {
	kb := keyBufs.Get().(*keyBuf)
	b := kb.b[:0]
	b = append(b, keyVersion...)
	b = appendString(b, scope)
	b = appendString(b, endpoint)
	b = appendString(b, modelGroup)
	b = appendMap(b, body, true)
	sum := sha256.Sum256(b)
	if cap(b) <= 1<<20 { // do not let one huge request pin a huge buffer in the pool
		kb.b = b
		keyBufs.Put(kb)
	}
	var out [sha256.Size * 2]byte
	hex.Encode(out[:], sum[:])
	return string(out[:])
}

func appendString(b []byte, s string) []byte {
	b = append(b, 's')
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	return append(b, s...)
}

func appendMap(b []byte, m map[string]any, top bool) []byte {
	var kbuf [24]string
	keys := kbuf[:0]
	for k := range m {
		if top && isVolatile(k) {
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	b = append(b, '{')
	for _, k := range keys {
		b = appendString(b, k)
		b = appendValue(b, m[k])
	}
	return append(b, '}')
}

func appendValue(b []byte, v any) []byte {
	switch x := v.(type) {
	case nil:
		return append(b, 'z')
	case string:
		return appendString(b, x)
	case bool:
		if x {
			return append(b, 't')
		}
		return append(b, 'f')
	case map[string]any:
		return appendMap(b, x, false)
	case []any:
		b = append(b, '[')
		for _, e := range x {
			b = appendValue(b, e)
		}
		return append(b, ']')
	case float64:
		return appendFloat(b, x)
	case json.Number:
		return appendNumber(b, string(x))
	case float32:
		return appendFloat(b, float64(x))
	case int:
		return appendInt(b, int64(x))
	case int64:
		return appendInt(b, x)
	case int32:
		return appendInt(b, int64(x))
	case int16:
		return appendInt(b, int64(x))
	case int8:
		return appendInt(b, int64(x))
	case uint:
		return appendUint(b, uint64(x))
	case uint64:
		return appendUint(b, x)
	case uint32:
		return appendUint(b, uint64(x))
	case uint16:
		return appendUint(b, uint64(x))
	case uint8:
		return appendUint(b, uint64(x))
	default:
		return appendViaJSON(b, v)
	}
}

func appendInt(b []byte, i int64) []byte {
	b = append(b, 'n')
	b = strconv.AppendInt(b, i, 10)
	return append(b, ';')
}

func appendUint(b []byte, u uint64) []byte {
	if u <= math.MaxInt64 {
		return appendInt(b, int64(u))
	}
	return appendFloat(b, float64(u))
}

func appendFloat(b []byte, f float64) []byte {
	// Integral values in the int64 range share the integer form, so 1.0 == 1 and -0 == 0.
	if f == math.Trunc(f) && f >= -(1<<63) && f < 1<<63 {
		return appendInt(b, int64(f))
	}
	b = append(b, 'n')
	b = strconv.AppendFloat(b, f, 'g', -1, 64)
	return append(b, ';')
}

func appendNumber(b []byte, s string) []byte {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return appendInt(b, i)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return appendFloat(b, f)
	}
	// Not a finite float64 (e.g. 1e999) or not a number at all: keep the literal.
	b = append(b, 'N')
	return appendString(b, s)
}

// appendViaJSON canonicalises a value of a non-JSON-native Go type through its JSON representation.
func appendViaJSON(b []byte, v any) []byte {
	raw, err := json.Marshal(v)
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err = dec.Decode(&generic); err == nil {
			return appendValue(b, generic)
		}
	}
	// Unmarshalable (channels, cycles, ...): never produced by a decoded request body. Stay deterministic.
	b = append(b, '?')
	return appendString(b, fmt.Sprintf("%T", v))
}

// Cacheable reports whether a request body should use the cache at all.
//
// ok is false when the body sets cache: {"no-cache": true} or cache: {"no-store": true}, when n > 1, or
// when temperature is explicitly > 0 and onlyDeterministic is true. noStore tells the caller that the
// response must not be written to the cache either: it is true for no-store, n > 1 and the temperature
// rule, and false for a plain no-cache (the lookup is skipped but the fresh response may refresh the cache).
//
// ttl is the per-request override from cache: {"ttl": seconds} (0 = use the default); it is capped at 30 days.
func Cacheable(body map[string]any, onlyDeterministic bool) (ok bool, noStore bool, ttl time.Duration) {
	ok = true
	if c, isMap := body["cache"].(map[string]any); isMap {
		if b, _ := c["no-cache"].(bool); b {
			ok = false
		}
		if b, _ := c["no-store"].(bool); b {
			ok, noStore = false, true
		}
		if secs, isNum := toFloat(c["ttl"]); isNum && secs > 0 {
			if secs >= maxRequestTTL.Seconds() {
				ttl = maxRequestTTL
			} else {
				ttl = time.Duration(secs * float64(time.Second))
			}
		}
	}
	if n, isNum := toFloat(body["n"]); isNum && n > 1 {
		ok, noStore = false, true
	}
	if onlyDeterministic {
		if t, isNum := toFloat(body["temperature"]); isNum && t > 0 {
			ok, noStore = false, true
		}
	}
	return ok, noStore, ttl
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, !math.IsNaN(x)
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case float32:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint64:
		return float64(x), true
	}
	return 0, false
}
