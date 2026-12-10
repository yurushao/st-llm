package secure

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

const (
	keyPrefix   = "sk-"
	keyBodyLen  = 48
	base62Chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// GenerateKey returns a new virtual key: "sk-" + 48 chars of base62 from crypto/rand.
// Sampling is unbiased: random bytes >= 248 (the largest multiple of 62 below 256) are rejected.
// 48 base62 chars carry ~285 bits of entropy.
func GenerateKey() string {
	out := make([]byte, 0, len(keyPrefix)+keyBodyLen)
	out = append(out, keyPrefix...)
	var buf [64]byte
	for len(out) < cap(out) {
		// crypto/rand.Read never returns an error on supported platforms (it aborts the process instead).
		_, _ = rand.Read(buf[:])
		for _, b := range buf {
			if b >= 248 {
				continue
			}
			out = append(out, base62Chars[b%62])
			if len(out) == cap(out) {
				break
			}
		}
	}
	return string(out)
}

// MaskKey renders a display-safe form: "sk-ab12...9f3c" (first 4 after the prefix + last 4).
// Inputs whose body is shorter than 16 chars are fully masked so that at most half is ever shown.
func MaskKey(plaintext string) string {
	prefix, body := "", plaintext
	if strings.HasPrefix(plaintext, keyPrefix) {
		prefix, body = keyPrefix, plaintext[len(keyPrefix):]
	}
	if len(body) < 16 {
		return prefix + "****"
	}
	return prefix + body[:4] + "..." + body[len(body)-4:]
}

// ConstantTimeEqual compares two secrets without leaking their content or length through timing:
// both sides are hashed first, then the fixed-size digests are compared in constant time.
func ConstantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}
