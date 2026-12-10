package secure

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"hash"

	"github.com/emmansun/gmsm/sm3"
)

// PurposeMAC derives an independent 256-bit subkey from secret for the given purpose label (HKDF with the
// suite's hash, same salt as the other subkeys, a distinct info string) and returns a keyed MAC over it:
// HMAC-SHA256 for the "standard" suite, HMAC-SM3 for "gm". Tags produced under one purpose are useless
// under another, and neither the key-hash pepper nor the encryption key is ever reused.
//
// The returned function is safe for concurrent use.
func PurposeMAC(kind, secret, purpose string) (func(msg []byte) []byte, error) {
	if len(secret) < minSecretLen {
		return nil, fmt.Errorf("secure: secret_key 长度不足，至少需要 %d 字节", minSecretLen)
	}
	if purpose == "" {
		return nil, fmt.Errorf("secure: 派生密钥必须指定用途")
	}
	var newHash func() hash.Hash
	switch kind {
	case "standard", "":
		kind, newHash = "standard", sha256.New
	case "gm":
		newHash = sm3.New
	default:
		return nil, fmt.Errorf("secure: 不支持的加密套件 %q（仅支持 standard 或 gm）", kind)
	}
	key, err := hkdf.Key(newHash, []byte(secret), []byte(hkdfSalt), fmt.Sprintf("stllm/v1/%s/mac/%s", kind, purpose), 32)
	if err != nil {
		return nil, fmt.Errorf("secure: 派生密钥失败: %w", err)
	}
	return func(msg []byte) []byte {
		m := hmac.New(newHash, key)
		m.Write(msg)
		return m.Sum(nil)
	}, nil
}
