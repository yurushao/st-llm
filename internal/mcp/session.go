package mcp

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SessionSigner issues and verifies the Mcp-Session-Id values the gateway hands to its own clients.
//
// A gateway session carries no server-side state beyond the negotiated protocol revision, so the id is a
// self-contained signed token: any replica behind a load balancer verifies it without shared storage. The
// token is bound to the credential that created it (a session id leaked to, or guessed by, another caller is
// useless) and expires after the configured lifetime, after which the client gets 404 and re-initialises as
// the specification prescribes. A session ended with DELETE is remembered as revoked on the replica that
// served the DELETE until it would have expired.
type SessionSigner struct {
	mac func([]byte) []byte
	ttl time.Duration

	mu      sync.Mutex
	revoked map[string]int64 // token -> expiry (unix seconds)
}

// NewSessionSigner builds a signer over a keyed MAC (see secure.PurposeMAC).
func NewSessionSigner(mac func([]byte) []byte, ttl time.Duration) *SessionSigner {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &SessionSigner{mac: mac, ttl: ttl, revoked: map[string]int64{}}
}

var b64 = base64.RawURLEncoding

func (s *SessionSigner) ownerTag(owner string) string {
	return hex.EncodeToString(s.mac([]byte("owner\x00" + owner))[:8])
}

// Issue creates a session id for owner (a stable identifier of the authenticated caller) and version.
func (s *SessionSigner) Issue(owner, version string, now time.Time) string {
	var nonce [9]byte
	_, _ = rand.Read(nonce[:])
	payload := version + "|" + strconv.FormatInt(now.Add(s.ttl).Unix(), 10) + "|" + b64.EncodeToString(nonce[:]) + "|" + s.ownerTag(owner)
	return b64.EncodeToString([]byte(payload)) + "." + b64.EncodeToString(s.mac([]byte("session\x00" + payload))[:24])
}

// Verify checks a session id presented by owner and returns the protocol revision it was negotiated for.
func (s *SessionSigner) Verify(token, owner string, now time.Time) (version string, ok bool) {
	if len(token) > 512 {
		return "", false
	}
	p, sig, found := strings.Cut(token, ".")
	if !found {
		return "", false
	}
	payload, err := b64.DecodeString(p)
	if err != nil {
		return "", false
	}
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(append([]byte("session\x00"), payload...))[:24]) {
		return "", false
	}
	parts := strings.Split(string(payload), "|")
	if len(parts) != 4 {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Unix() >= exp {
		return "", false
	}
	if !hmac.Equal([]byte(parts[3]), []byte(s.ownerTag(owner))) {
		return "", false
	}
	s.mu.Lock()
	_, gone := s.revoked[token]
	s.mu.Unlock()
	if gone {
		return "", false
	}
	return parts[0], true
}

// Revoke ends a session on this replica. It reports whether the token was a live session of owner.
func (s *SessionSigner) Revoke(token, owner string, now time.Time) bool {
	if _, ok := s.Verify(token, owner, now); !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.revoked) >= 100_000 { // bounded: drop entries that have expired anyway, then arbitrary ones
		for t, exp := range s.revoked {
			if exp <= now.Unix() || len(s.revoked) >= 100_000 {
				delete(s.revoked, t)
			}
			if len(s.revoked) < 90_000 {
				break
			}
		}
	}
	s.revoked[token] = now.Add(s.ttl).Unix()
	return true
}
