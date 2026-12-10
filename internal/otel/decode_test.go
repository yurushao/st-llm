package otel

import (
	"encoding/binary"
	"fmt"
	"math"
	"testing"
)

// An independent, schema-less protobuf reader used only by the tests: it parses the wire format into a tree
// and the assertions address fields by the numbers published in opentelemetry-proto. It shares no code with
// the encoder (not even the varint helpers).

type pfield struct {
	num  int
	wt   int
	u    uint64 // varint / fixed value
	data []byte // length-delimited payload
}

func rdVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, -1
}

func parse(t testing.TB, b []byte) []pfield {
	t.Helper()
	var out []pfield
	for len(b) > 0 {
		tag, n := rdVarint(b)
		if n < 0 {
			t.Fatalf("bad tag varint")
		}
		b = b[n:]
		f := pfield{num: int(tag >> 3), wt: int(tag & 7)}
		switch f.wt {
		case 0:
			v, m := rdVarint(b)
			if m < 0 {
				t.Fatalf("bad varint in field %d", f.num)
			}
			f.u, b = v, b[m:]
		case 1:
			if len(b) < 8 {
				t.Fatalf("short fixed64 in field %d", f.num)
			}
			f.u, b = binary.LittleEndian.Uint64(b), b[8:]
		case 5:
			if len(b) < 4 {
				t.Fatalf("short fixed32 in field %d", f.num)
			}
			f.u, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		case 2:
			l, m := rdVarint(b)
			if m < 0 || uint64(len(b)-m) < l {
				t.Fatalf("bad length in field %d", f.num)
			}
			f.data, b = b[m:m+int(l)], b[m+int(l):]
		default:
			t.Fatalf("unsupported wire type %d in field %d", f.wt, f.num)
		}
		out = append(out, f)
	}
	return out
}

func all(fs []pfield, num int) []pfield {
	var out []pfield
	for _, f := range fs {
		if f.num == num {
			out = append(out, f)
		}
	}
	return out
}

func one(t testing.TB, fs []pfield, num int) pfield {
	t.Helper()
	fl := all(fs, num)
	if len(fl) != 1 {
		t.Fatalf("field %d: want exactly 1, got %d", num, len(fl))
	}
	return fl[0]
}

func has(fs []pfield, num int) bool { return len(all(fs, num)) > 0 }

// decodeAttrs reads repeated KeyValue{key=1,value=2} into a map with Go-typed values.
func decodeAttrs(t testing.TB, kvs []pfield) map[string]any {
	t.Helper()
	out := map[string]any{}
	for _, kv := range kvs {
		fs := parse(t, kv.data)
		key := string(one(t, fs, 1).data)
		out[key] = decodeAny(t, one(t, fs, 2).data)
	}
	return out
}

func decodeAny(t testing.TB, b []byte) any {
	t.Helper()
	fs := parse(t, b)
	if len(fs) != 1 {
		t.Fatalf("AnyValue must hold exactly one member, got %d", len(fs))
	}
	f := fs[0]
	switch f.num {
	case 1:
		return string(f.data)
	case 2:
		return f.u == 1
	case 3:
		return int64(f.u)
	case 4:
		return math.Float64frombits(f.u)
	case 5:
		var arr []string
		for _, v := range all(parse(t, f.data), 1) {
			arr = append(arr, fmt.Sprint(decodeAny(t, v.data)))
		}
		return arr
	}
	t.Fatalf("unexpected AnyValue member %d", f.num)
	return nil
}
