package kafka

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// maxResponseSize bounds one broker response (Metadata of a large cluster is the biggest the producer reads).
const maxResponseSize = 32 << 20

// SASL holds the credentials of a SASL mechanism.
type SASL struct {
	Mechanism string // PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512
	Username  string
	Password  string
}

// DialFunc opens the TCP connection to a broker.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// connOptions is what a broker connection needs from the producer's configuration.
type connOptions struct {
	clientID string
	tls      *tls.Config // nil = plaintext
	sasl     *SASL
	dial     DialFunc
	timeout  time.Duration // dial, handshake and each request
}

// conn is one authenticated broker connection. Requests are strictly sequential (one in flight).
type conn struct {
	mu       sync.Mutex
	nc       net.Conn
	addr     string
	opts     *connOptions
	corr     int32
	versions map[int16]apiRange
	broken   bool
}

// authError marks failures that retrying cannot fix without a configuration change (bad credentials,
// unsupported mechanism). The producer still retries (credentials may be provisioned later) but logs them as such.
type authError struct{ err error }

func (e *authError) Error() string { return e.err.Error() }
func (e *authError) Unwrap() error { return e.err }

// dialConn connects, negotiates API versions and authenticates.
func dialConn(ctx context.Context, addr string, opts *connOptions) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	nc, err := opts.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = nc.SetDeadline(deadline)
	// Cancelling ctx (producer shutdown) must also interrupt a handshake that is blocked reading.
	stopWatch := context.AfterFunc(ctx, func() { nc.Close() })
	defer stopWatch()
	if opts.tls != nil {
		cfg := opts.tls.Clone()
		if cfg.ServerName == "" {
			host, _, herr := net.SplitHostPort(addr)
			if herr != nil {
				host = addr
			}
			cfg.ServerName = host
		}
		tc := tls.Client(nc, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			nc.Close()
			return nil, fmt.Errorf("kafka: TLS handshake: %w", err)
		}
		nc = tc
	}
	c := &conn{nc: nc, addr: addr, opts: opts}
	if err := c.handshake(); err != nil {
		nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return c, nil
}

func (c *conn) handshake() error {
	body, err := c.roundTripLocked(apiApiVersions, 0, nil, time.Time{})
	if err != nil {
		return fmt.Errorf("kafka: ApiVersions: %w", err)
	}
	if c.versions, err = parseApiVersions(body); err != nil {
		return fmt.Errorf("kafka: ApiVersions: %w", err)
	}
	if c.opts.sasl == nil {
		return nil
	}
	return c.authenticate()
}

func (c *conn) authenticate() error {
	s := c.opts.sasl
	if _, err := pickVersion(c.versions, apiSaslHandshake); err != nil {
		return &authError{err}
	}
	authV, err := pickVersion(c.versions, apiSaslAuthenticate)
	if err != nil {
		return &authError{err}
	}
	body, err := c.roundTripLocked(apiSaslHandshake, 1, encodeSaslHandshake(s.Mechanism), time.Time{})
	if err != nil {
		return fmt.Errorf("kafka: SaslHandshake: %w", err)
	}
	code, mechs, err := parseSaslHandshake(body)
	if err != nil {
		return fmt.Errorf("kafka: SaslHandshake: %w", err)
	}
	if code != errNone {
		return &authError{fmt.Errorf("kafka: SASL mechanism %s rejected (%w; broker offers %v)", s.Mechanism, code, mechs)}
	}
	exchange := func(token []byte) ([]byte, error) {
		body, err := c.roundTripLocked(apiSaslAuthenticate, authV, encodeSaslAuthenticate(token), time.Time{})
		if err != nil {
			return nil, fmt.Errorf("kafka: SaslAuthenticate: %w", err)
		}
		code, msg, reply, err := parseSaslAuthenticate(authV, body)
		if err != nil {
			return nil, fmt.Errorf("kafka: SaslAuthenticate: %w", err)
		}
		if code != errNone {
			// The broker's message never contains the password; it is kept because it names the cause.
			return nil, &authError{fmt.Errorf("kafka: SASL authentication failed (%w): %s", code, msg)}
		}
		return reply, nil
	}
	switch s.Mechanism {
	case SASLPlain:
		_, err := exchange(plainToken(s.Username, s.Password))
		return err
	case SASLScramSHA256, SASLScramSHA512:
		sc, err := newScramClient(s.Mechanism, s.Username, s.Password)
		if err != nil {
			return &authError{err}
		}
		serverFirst, err := exchange(sc.first())
		if err != nil {
			return err
		}
		final, err := sc.final(serverFirst)
		if err != nil {
			return &authError{err}
		}
		serverFinal, err := exchange(final)
		if err != nil {
			return err
		}
		if err := sc.verify(serverFinal); err != nil {
			return &authError{err}
		}
		return nil
	}
	return &authError{fmt.Errorf("kafka: unsupported SASL mechanism %q", s.Mechanism)}
}

// roundTrip sends one request and reads its response body, bounded by deadline (zero = the configured timeout).
// Any failure poisons the connection: a half-read response cannot be resynchronised.
func (c *conn) roundTrip(api, version int16, body []byte, deadline time.Time) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return nil, errors.New("kafka: connection is closed")
	}
	if deadline.IsZero() {
		deadline = time.Now().Add(c.opts.timeout)
	}
	_ = c.nc.SetDeadline(deadline)
	out, err := c.roundTripLocked(api, version, body, deadline)
	if err != nil {
		c.broken = true
		c.nc.Close()
	}
	return out, err
}

func (c *conn) roundTripLocked(api, version int16, body []byte, _ time.Time) ([]byte, error) {
	c.corr++
	corr := c.corr
	if _, err := c.nc.Write(encodeRequest(api, version, corr, c.opts.clientID, body)); err != nil {
		return nil, err
	}
	var head [8]byte
	if _, err := io.ReadFull(c.nc, head[:]); err != nil {
		return nil, err
	}
	size := int64(int32(binary.BigEndian.Uint32(head[0:])))
	if size < 4 || size > maxResponseSize {
		return nil, fmt.Errorf("kafka: response size %d out of range", size)
	}
	if got := int32(binary.BigEndian.Uint32(head[4:])); got != corr {
		return nil, fmt.Errorf("kafka: correlation id mismatch (sent %d, got %d)", corr, got)
	}
	resp := make([]byte, size-4)
	if _, err := io.ReadFull(c.nc, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// close closes the socket without waiting for a request in flight (which then fails and marks the connection
// broken).
func (c *conn) close() { c.nc.Close() }

func (c *conn) isBroken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.broken
}
