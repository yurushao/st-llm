package provider

import (
	"bytes"
	"context"
	"io"
	"testing"

	"stllm/internal/convert"
	"stllm/internal/core"
)

// FuzzEventStreamDecoder: arbitrary bytes never panic, never make the decoder loop or over-read, and decoding
// does not depend on how the bytes were split into reads. The stream wrappers built on the decoder (Converse
// and InvokeModel) must end with io.EOF or a sticky *core.Error.
func FuzzEventStreamDecoder(f *testing.F) {
	good := esFrame("contentBlockDelta", `{"delta":{"text":"hi"}}`)
	f.Add(good, 3)
	f.Add(append(append([]byte(nil), good...), good...), 17)
	f.Add(EncodeEventStreamMessage([][2]string{{":exception-type", "throttlingException"}, {":message-type", "exception"}}, []byte(`{"message":"x"}`)), 1)
	f.Add(EncodeEventStreamMessage([][2]string{{":event-type", "chunk"}, {":message-type", "event"}}, []byte(`{"bytes":"eyJ0eXBlIjoicGluZyJ9"}`)), 5)
	f.Add([]byte{0, 0, 0, 16, 0, 0, 0, 0, 5, 0xc2, 0x48, 0xeb, 0x7d, 0x98, 0xc8, 0xff}, 2)
	f.Add(good[:len(good)-3], 4)
	f.Add([]byte("HTTP/1.1 200 OK\r\n\r\n"), 9)
	f.Fuzz(func(t *testing.T, data []byte, split int) {
		decode := func(chunks [][]byte) (msgs []EventStreamMessage, err error) {
			var dec EventStreamDecoder
			for _, c := range chunks {
				_, _ = dec.Write(c)
				for i := 0; ; i++ {
					if i > len(data)+2 {
						t.Fatal("decoder does not make progress")
					}
					msg, ok, derr := dec.Next()
					if derr != nil {
						return msgs, derr
					}
					if !ok {
						break
					}
					msgs = append(msgs, msg)
				}
			}
			if dec.Buffered() > len(data) {
				t.Fatal("decoder buffered more than it was given")
			}
			return msgs, nil
		}
		whole, werr := decode([][]byte{data})
		if split < 0 {
			split = -split
		}
		cut := 0
		if len(data) > 0 {
			cut = split % (len(data) + 1)
		}
		parts, perr := decode([][]byte{data[:cut], data[cut:]})
		if (werr == nil) != (perr == nil) || len(whole) != len(parts) {
			t.Fatalf("split at %d changes the result: %d msgs err %v vs %d msgs err %v", cut, len(whole), werr, len(parts), perr)
		}
		for i := range whole {
			if !bytes.Equal(whole[i].Payload, parts[i].Payload) || len(whole[i].Headers) != len(parts[i].Headers) {
				t.Fatalf("message %d differs after a split", i)
			}
		}
		for _, invoke := range []bool{false, true} {
			var s core.Stream = newBedrockStream(io.NopCloser(bytes.NewReader(data)), 0, nil, context.Background(), "bedrock", invoke, nil)
			if !invoke {
				s = convert.BedrockToOpenAIStream(s, "m", true)
			}
			for i := 0; i < len(data)+16; i++ {
				if _, err := s.Recv(); err != nil {
					if _, again := s.Recv(); again == nil {
						t.Fatal("event after a terminal error")
					}
					break
				}
			}
			_ = s.Close()
		}
	})
}
