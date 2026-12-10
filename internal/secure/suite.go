// Package secure holds the gateway's security primitives: key hashing and at-rest encryption
// (standard and 国密 suites), virtual-key generation, log redaction, IP allow-lists, client-IP
// extraction, login throttling and SSRF validation of upstream URLs.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
	"sync"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
)

// Suite bundles the hash + encryption primitives.
// "standard": HMAC-SHA256 + AES-256-GCM. "gm" (国密): HMAC-SM3 + SM4-GCM.
type Suite interface {
	Name() string
	// HashKey returns the hex digest stored for a virtual API key: HMAC(pepperKey, plaintext). Deterministic.
	HashKey(plaintext string) string
	// Encrypt returns "enc:<suite-tag>:<base64url(nonce||ciphertext||tag)>". Random nonce per call.
	Encrypt(plaintext string) (string, error)
	// Decrypt accepts values produced by Encrypt (of this suite); values without the "enc:" prefix are
	// returned unchanged (plaintext passthrough, so config-file keys work). Wrong key / tampering → error.
	Decrypt(value string) (string, error)
}

const (
	encPrefix = "enc:"
	// Suite tags embedded in ciphertexts. Changing them invalidates stored data.
	tagStandard = "std"
	tagGM       = "gm"

	hkdfSalt     = "stllm/v1/kdf-salt"
	infoHashKey  = "stllm/v1/%s/key-hash"
	infoEncrypt  = "stllm/v1/%s/encrypt"
	minSecretLen = 16
)

// ErrDecrypt is returned for every decryption failure (wrong key, tampering, malformed value). It is
// deliberately unspecific so callers cannot be turned into an oracle.
var ErrDecrypt = errors.New("secure: 解密失败（密钥不匹配或数据已损坏）")

type suite struct {
	name   string
	prefix string // "enc:<tag>:", also used as AEAD additional data (domain separation between suites)
	aead   cipher.AEAD
	macs   sync.Pool // hash.Hash (keyed HMAC), reused to keep HashKey allocation-light on the auth hot path
}

// New derives independent subkeys for hashing and encryption from secret with HKDF (SHA-256 for
// standard; HKDF over SM3 for gm) using distinct info labels. secret must be >= 16 bytes.
func New(kind, secret string) (Suite, error) {
	if len(secret) < minSecretLen {
		return nil, fmt.Errorf("secure: secret_key 长度不足，至少需要 %d 字节", minSecretLen)
	}
	var (
		newHash func() hash.Hash
		tag     string
		encLen  int
	)
	switch kind {
	case "standard", "":
		kind, newHash, tag, encLen = "standard", sha256.New, tagStandard, 32
	case "gm":
		newHash, tag, encLen = sm3.New, tagGM, 16
	default:
		return nil, fmt.Errorf("secure: 不支持的加密套件 %q（仅支持 standard 或 gm）", kind)
	}
	hashKey, err := hkdf.Key(newHash, []byte(secret), []byte(hkdfSalt), fmt.Sprintf(infoHashKey, kind), 32)
	if err != nil {
		return nil, fmt.Errorf("secure: 派生哈希密钥失败: %w", err)
	}
	encKey, err := hkdf.Key(newHash, []byte(secret), []byte(hkdfSalt), fmt.Sprintf(infoEncrypt, kind), encLen)
	if err != nil {
		return nil, fmt.Errorf("secure: 派生加密密钥失败: %w", err)
	}
	var block cipher.Block
	if kind == "gm" {
		block, err = sm4.NewCipher(encKey)
	} else {
		block, err = aes.NewCipher(encKey)
	}
	if err != nil {
		return nil, fmt.Errorf("secure: 初始化分组密码失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secure: 初始化 GCM 失败: %w", err)
	}
	s := &suite{name: kind, prefix: encPrefix + tag + ":", aead: aead}
	s.macs.New = func() any { return hmac.New(newHash, hashKey) }
	return s, nil
}

func (s *suite) Name() string { return s.name }

func (s *suite) HashKey(plaintext string) string {
	m := s.macs.Get().(hash.Hash)
	m.Reset()
	m.Write([]byte(plaintext))
	var sum [64]byte
	out := hex.EncodeToString(m.Sum(sum[:0]))
	s.macs.Put(m)
	return out
}

func (s *suite) Encrypt(plaintext string) (string, error) {
	ns := s.aead.NonceSize()
	buf := make([]byte, ns, ns+len(plaintext)+s.aead.Overhead())
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("secure: 生成随机数失败: %w", err)
	}
	buf = s.aead.Seal(buf, buf[:ns], []byte(plaintext), []byte(s.prefix))
	return s.prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

func (s *suite) Decrypt(value string) (string, error) {
	if !strings.HasPrefix(value, encPrefix) {
		return value, nil
	}
	if !strings.HasPrefix(value, s.prefix) {
		return "", ErrDecrypt
	}
	raw, err := base64.RawURLEncoding.DecodeString(value[len(s.prefix):])
	if err != nil {
		return "", ErrDecrypt
	}
	ns := s.aead.NonceSize()
	if len(raw) < ns+s.aead.Overhead() {
		return "", ErrDecrypt
	}
	pt, err := s.aead.Open(nil, raw[:ns], raw[ns:], []byte(s.prefix))
	if err != nil {
		return "", ErrDecrypt
	}
	return string(pt), nil
}

// IsEncrypted reports whether value carries the "enc:" envelope produced by Suite.Encrypt.
func IsEncrypted(value string) bool { return strings.HasPrefix(value, encPrefix) }
