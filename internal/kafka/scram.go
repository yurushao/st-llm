package kafka

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// SASL mechanisms.
const (
	SASLPlain       = "PLAIN"
	SASLScramSHA256 = "SCRAM-SHA-256"
	SASLScramSHA512 = "SCRAM-SHA-512"
)

// maxScramIterations bounds the PBKDF2 work a broker can demand (Kafka's default is 4096).
const maxScramIterations = 1 << 20

// scramClient runs the client side of SCRAM (RFC 5802 / RFC 7677) without channel binding, as Kafka uses it.
// The password is used as given: SASLprep (RFC 4013) normalisation is NOT applied, so passwords containing
// characters that SASLprep would map or prohibit may not authenticate.
type scramClient struct {
	newHash  func() hash.Hash
	size     int
	user     string
	password string
	nonce    string

	firstBare string
	serverSig []byte
}

func newScramClient(mechanism, user, password string) (*scramClient, error) {
	c := &scramClient{user: user, password: password}
	switch mechanism {
	case SASLScramSHA256:
		c.newHash, c.size = sha256.New, sha256.Size
	case SASLScramSHA512:
		c.newHash, c.size = sha512.New, sha512.Size
	default:
		return nil, fmt.Errorf("kafka: unsupported SCRAM mechanism %q", mechanism)
	}
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	c.nonce = base64.RawStdEncoding.EncodeToString(raw[:])
	return c, nil
}

var scramEscaper = strings.NewReplacer("=", "=3D", ",", "=2C")

// first returns the client-first message.
func (c *scramClient) first() []byte {
	c.firstBare = "n=" + scramEscaper.Replace(c.user) + ",r=" + c.nonce
	return []byte("n,," + c.firstBare)
}

func (c *scramClient) hmac(key []byte, msg string) []byte {
	m := hmac.New(c.newHash, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// final consumes the server-first message and returns the client-final message.
func (c *scramClient) final(serverFirst []byte) ([]byte, error) {
	var nonce, saltB64 string
	iters := 0
	for _, f := range strings.Split(string(serverFirst), ",") {
		switch {
		case strings.HasPrefix(f, "r="):
			nonce = f[2:]
		case strings.HasPrefix(f, "s="):
			saltB64 = f[2:]
		case strings.HasPrefix(f, "i="):
			iters, _ = strconv.Atoi(f[2:])
		case strings.HasPrefix(f, "e="):
			return nil, errors.New("kafka: SCRAM server error: " + f[2:])
		case strings.HasPrefix(f, "m="):
			return nil, errors.New("kafka: SCRAM mandatory extension not supported")
		}
	}
	if len(nonce) <= len(c.nonce) || !strings.HasPrefix(nonce, c.nonce) {
		return nil, errors.New("kafka: SCRAM server nonce does not extend the client nonce")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("kafka: SCRAM server salt is invalid")
	}
	if iters < 4096 || iters > maxScramIterations {
		return nil, fmt.Errorf("kafka: SCRAM iteration count %d out of the accepted range", iters)
	}
	salted, err := pbkdf2.Key(c.newHash, c.password, salt, iters, c.size)
	if err != nil {
		return nil, err
	}
	clientKey := c.hmac(salted, "Client Key")
	h := c.newHash()
	h.Write(clientKey)
	storedKey := h.Sum(nil)
	withoutProof := "c=biws,r=" + nonce
	authMsg := c.firstBare + "," + string(serverFirst) + "," + withoutProof
	sig := c.hmac(storedKey, authMsg)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	c.serverSig = c.hmac(c.hmac(salted, "Server Key"), authMsg)
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

// verify checks the server-final message (mutual authentication: the broker proves it knows the credential).
func (c *scramClient) verify(serverFinal []byte) error {
	for _, f := range strings.Split(string(serverFinal), ",") {
		if strings.HasPrefix(f, "e=") {
			return errors.New("kafka: SCRAM server error: " + f[2:])
		}
		if strings.HasPrefix(f, "v=") {
			got, err := base64.StdEncoding.DecodeString(f[2:])
			if err != nil || !hmac.Equal(got, c.serverSig) || len(c.serverSig) == 0 {
				return errors.New("kafka: SCRAM server signature mismatch")
			}
			return nil
		}
	}
	return errors.New("kafka: SCRAM server-final message has no signature")
}

// plainToken is the SASL/PLAIN initial response (RFC 4616): authzid NUL authcid NUL password.
func plainToken(user, password string) []byte {
	return bytes.Join([][]byte{nil, []byte(user), []byte(password)}, []byte{0})
}
