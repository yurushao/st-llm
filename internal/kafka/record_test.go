package kafka

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"reflect"
	"testing"
)

func TestVarintRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, -1, 63, -64, 64, 300, -300, math.MaxInt32, math.MinInt32, math.MaxInt64, math.MinInt64} {
		b := appendVarint(nil, v)
		if len(b) != varintLen(v) {
			t.Fatalf("varintLen(%d) = %d, encoded %d", v, varintLen(v), len(b))
		}
		r := &rd{b: b}
		if got := r.varint(); got != v || r.err != nil || r.remaining() != 0 {
			t.Fatalf("varint %d → %d (%v)", v, got, r.err)
		}
	}
	// Known encodings (protobuf zig-zag): 0→00, -1→01, 1→02, -2→03, 150→ac 02.
	for v, want := range map[int64]string{0: "00", -1: "01", 1: "02", -2: "03", 150: "ac02"} {
		if got := hex.EncodeToString(appendVarint(nil, v)); got != want {
			t.Fatalf("varint(%d) = %s, want %s", v, got, want)
		}
	}
	for _, bad := range [][]byte{{}, {0x80}, bytes.Repeat([]byte{0xff}, 11), {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02}} {
		r := &rd{b: bad}
		r.varint()
		if r.err == nil {
			t.Fatalf("varint %x accepted", bad)
		}
	}
}

func TestBatchRoundTrip(t *testing.T) {
	recs := []Record{
		{Key: []byte("k1"), Value: []byte("hello"), Timestamp: 1700000000000},
		{Key: nil, Value: []byte{}, Timestamp: 1700000000005, Headers: []Header{{Key: "h", Value: []byte("v")}, {Key: "nil"}}},
		{Key: []byte{}, Value: bytes.Repeat([]byte("z"), 5000), Timestamp: 1699999999990},
	}
	for _, codec := range []int8{CompressionNone, CompressionGzip} {
		enc, err := EncodeBatch(recs, codec)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeBatches(append(append([]byte{}, enc...), enc...)) // two batches back to back
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("%d batches", len(got))
		}
		b := got[0]
		if b.ProducerID != -1 || b.ProducerEpoch != -1 || b.BaseSequence != -1 || b.BaseOffset != 0 ||
			b.BaseTimestamp != 1700000000000 || b.MaxTimestamp != 1700000000005 || int8(b.Attributes) != codec {
			t.Fatalf("header %+v", b)
		}
		if len(b.Records) != 3 {
			t.Fatalf("%d records", len(b.Records))
		}
		for i := range recs {
			w, g := recs[i], b.Records[i]
			if !bytes.Equal(w.Value, g.Value) || w.Timestamp != g.Timestamp || (w.Key == nil) != (g.Key == nil) || !bytes.Equal(w.Key, g.Key) {
				t.Fatalf("record %d: %+v", i, g)
			}
			if len(w.Headers) != len(g.Headers) {
				t.Fatalf("record %d headers", i)
			}
			for j := range w.Headers {
				if w.Headers[j].Key != g.Headers[j].Key || !bytes.Equal(w.Headers[j].Value, g.Headers[j].Value) {
					t.Fatalf("record %d header %d", i, j)
				}
			}
		}
		// Any single corrupted byte after the length field is detected.
		for _, off := range []int{17, 21, 30, 58, len(enc) - 1} {
			bad := append([]byte{}, enc...)
			bad[off] ^= 0x40
			if _, err := DecodeBatches(bad); err == nil {
				t.Fatalf("corruption at %d not detected", off)
			}
		}
		if _, err := DecodeBatches(enc[:len(enc)-3]); err == nil {
			t.Fatal("truncation not detected")
		}
	}
	if _, err := EncodeBatch(nil, CompressionNone); err == nil {
		t.Fatal("empty batch accepted")
	}
	if _, err := EncodeBatch(recs, 4); err == nil {
		t.Fatal("zstd accepted")
	}
}

// A record batch captured from a real broker's log would be the ideal vector; lacking one in the repository, this
// pins the exact bytes of a minimal batch so that an accidental layout change is caught (the layout itself is
// verified against a real broker by the integration test).
func TestBatchGolden(t *testing.T) {
	enc, err := EncodeBatch([]Record{{Key: []byte("k"), Value: []byte("v"), Timestamp: 1}}, CompressionNone)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 61+9 {
		t.Fatalf("len %d", len(enc))
	}
	// record: length=8 (zig-zag 0x10), attrs 0, tsDelta 0, offsetDelta 0, keyLen 1 (0x02) 'k', valLen 1 (0x02) 'v', headers 0
	if got := hex.EncodeToString(enc[61:]); got != "10000000026b027600" {
		t.Fatalf("record bytes %s", got)
	}
	if enc[16] != 2 || !reflect.DeepEqual(enc[8:12], []byte{0, 0, 0, 58}) {
		t.Fatalf("magic/length % x", enc[8:17])
	}
}

func TestEncodedRecordSizeIsUpperBound(t *testing.T) {
	recs := make([]Record, 300)
	sum := 0
	for i := range recs {
		recs[i] = Record{Key: bytes.Repeat([]byte("k"), i%7), Value: bytes.Repeat([]byte("v"), i*3), Timestamp: int64(i) * 1e12}
		sum += EncodedRecordSize(&recs[i])
	}
	enc, _ := EncodeBatch(recs, CompressionNone)
	if len(enc)-61 > sum {
		t.Fatalf("encoded %d > bound %d", len(enc)-61, sum)
	}
}

// Values from Apache Kafka's UtilsTest#testMurmur2.
func TestMurmur2(t *testing.T) {
	cases := map[string]int32{
		"21":                         -973932308,
		"foobar":                     -790332482,
		"a-little-bit-long-string":   -985981536,
		"a-little-bit-longer-string": -1486304829,
		"lkjh234lh9fiuh90y23oiuhsafujhadof229phr9h19h89h8": -58897971,
		"abc": 479470107,
	}
	for in, want := range cases {
		if got := int32(murmur2([]byte(in))); got != want {
			t.Errorf("murmur2(%q) = %d, want %d", in, got, want)
		}
	}
}

// RFC 7677 §3 example exchange.
func TestScramSHA256RFCVector(t *testing.T) {
	c, err := newScramClient(SASLScramSHA256, "user", "pencil")
	if err != nil {
		t.Fatal(err)
	}
	c.nonce = "rOprNGfwEbeRWgbNEkqO"
	if got := string(c.first()); got != "n,,n=user,r=rOprNGfwEbeRWgbNEkqO" {
		t.Fatalf("client-first %q", got)
	}
	final, err := c.final([]byte("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"))
	if err != nil {
		t.Fatal(err)
	}
	want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if string(final) != want {
		t.Fatalf("client-final\n got %s\nwant %s", final, want)
	}
	if err := c.verify([]byte("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")); err != nil {
		t.Fatal(err)
	}
	if err := c.verify([]byte("v=" + base64.StdEncoding.EncodeToString(make([]byte, 32)))); err == nil {
		t.Fatal("forged server signature accepted")
	}
	// Hostile server-first messages.
	for _, sf := range []string{
		"r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
		"r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", // nonce not extended
		"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=1",
		"r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=999999999",
		"r=rOprNGfwEbeRWgbNEkqOx,s=!!,i=4096",
		"e=other-error",
	} {
		c2, _ := newScramClient(SASLScramSHA256, "user", "pencil")
		c2.nonce = "rOprNGfwEbeRWgbNEkqO"
		c2.first()
		if _, err := c2.final([]byte(sf)); err == nil {
			t.Fatalf("server-first %q accepted", sf)
		}
	}
}

func FuzzDecodeBatches(f *testing.F) {
	for _, codec := range []int8{CompressionNone, CompressionGzip} {
		enc, _ := EncodeBatch([]Record{{Key: []byte("k"), Value: []byte("value"), Timestamp: 5, Headers: []Header{{Key: "a", Value: []byte("b")}}}, {Value: []byte("x")}}, codec)
		f.Add(enc)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		batches, err := DecodeBatches(data)
		if err != nil {
			return
		}
		// Whatever decodes must re-encode to something that decodes to the same records.
		for _, b := range batches {
			if len(b.Records) == 0 {
				continue
			}
			enc, err := EncodeBatch(b.Records, CompressionNone)
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			again, err := DecodeBatches(enc)
			if err != nil || len(again) != 1 || len(again[0].Records) != len(b.Records) {
				t.Fatalf("re-decode: %v", err)
			}
			for i := range b.Records {
				if !bytes.Equal(again[0].Records[i].Value, b.Records[i].Value) || !bytes.Equal(again[0].Records[i].Key, b.Records[i].Key) {
					t.Fatalf("record %d changed", i)
				}
			}
		}
	})
}

// FuzzEncodeDecode checks the encoder against the decoder for arbitrary record contents.
func FuzzEncodeDecode(f *testing.F) {
	f.Add([]byte("key"), []byte("value"), int64(1700000000000), int64(3), true, uint8(3))
	f.Fuzz(func(t *testing.T, key, value []byte, ts, delta int64, gz bool, n uint8) {
		count := int(n%20) + 1
		recs := make([]Record, count)
		for i := range recs {
			recs[i] = Record{Key: key, Value: value, Timestamp: ts + int64(i)*delta}
			if i%2 == 1 {
				recs[i].Key = nil
				recs[i].Headers = []Header{{Key: string(key), Value: value}}
			}
		}
		codec := CompressionNone
		if gz {
			codec = CompressionGzip
		}
		enc, err := EncodeBatch(recs, codec)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeBatches(enc)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(got) != 1 || len(got[0].Records) != count {
			t.Fatal("count")
		}
		for i := range recs {
			g := got[0].Records[i]
			if !bytes.Equal(g.Value, value) || g.Timestamp != recs[i].Timestamp || (recs[i].Key == nil) != (g.Key == nil) {
				t.Fatalf("record %d mismatch", i)
			}
		}
	})
}

// FuzzResponses feeds arbitrary bytes to every response parser: none may panic or over-allocate.
func FuzzResponses(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 8}, int16(8))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff}, int16(1))
	f.Fuzz(func(t *testing.T, data []byte, version int16) {
		_, _ = parseApiVersions(data)
		_, _ = parseMetadata(version%9, data, "t")
		_, _, _ = parseProduceResponse(version%9, data, "t")
		_, _, _ = parseSaslHandshake(data)
		_, _, _, _ = parseSaslAuthenticate(version%2, data)
	})
}
