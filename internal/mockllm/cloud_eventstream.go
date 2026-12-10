package mockllm

import (
	"encoding/binary"
	"hash/crc32"
)

// EncodeEventStreamMessage encodes one message of the AWS event stream encoding
// ("application/vnd.amazon.eventstream"):
//
//	total length (4, big endian) | headers length (4) | prelude CRC32 (4) | headers | payload | message CRC32 (4)
//
// Both CRCs are the IEEE CRC-32 (the one gzip uses); the prelude CRC covers the first 8 bytes, the message CRC
// everything before it. Each header is: name length (1) | name | value type (1) | value; every header here is a
// string (type 7: 2-byte big-endian length + bytes). The encoder is written independently of the gateway's decoder.
func EncodeEventStreamMessage(headers [][2]string, payload []byte) []byte {
	var hb []byte
	for _, h := range headers {
		name, val := h[0], h[1]
		if len(name) > 255 {
			name = name[:255]
		}
		if len(val) > 0xFFFF {
			val = val[:0xFFFF]
		}
		hb = append(hb, byte(len(name)))
		hb = append(hb, name...)
		hb = append(hb, 7)
		hb = binary.BigEndian.AppendUint16(hb, uint16(len(val)))
		hb = append(hb, val...)
	}
	total := 12 + len(hb) + len(payload) + 4
	out := make([]byte, 0, total)
	out = binary.BigEndian.AppendUint32(out, uint32(total))
	out = binary.BigEndian.AppendUint32(out, uint32(len(hb)))
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[:8]))
	out = append(out, hb...)
	out = append(out, payload...)
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
	return out
}

func eventFrame(eventType string, payload []byte) []byte {
	return EncodeEventStreamMessage([][2]string{
		{":event-type", eventType}, {":content-type", "application/json"}, {":message-type", "event"},
	}, payload)
}

func exceptionFrame(exceptionType string, payload []byte) []byte {
	return EncodeEventStreamMessage([][2]string{
		{":exception-type", exceptionType}, {":content-type", "application/json"}, {":message-type", "exception"},
	}, payload)
}
