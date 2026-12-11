// Package kafkatest is an in-process fake Kafka cluster for tests: several TCP "brokers" that speak the subset
// of the Kafka protocol a producer needs (ApiVersions, Metadata, Produce, SaslHandshake, SaslAuthenticate),
// with movable partition leaders and fault injection. Its request parsing is written independently of the
// producer's encoders (it shares only the record-batch decoder, which is itself checked against a real broker).
package kafkatest

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/kafka"
)

// Options configures a Cluster.
type Options struct {
	Brokers    int // default 1
	Topic      string
	Partitions int // default 1
	// SASLUser / SASLPassword enable SASL; Mechanisms defaults to PLAIN, SCRAM-SHA-256 and SCRAM-SHA-512.
	SASLUser     string
	SASLPassword string
	Mechanisms   []string
	TLS          *tls.Config // non-nil: brokers listen with TLS
	// MaxProduceVersion / MaxMetadataVersion cap what ApiVersions advertises (default 8 / 8); MinProduceVersion
	// defaults to 3.
	MaxProduceVersion  int16
	MaxMetadataVersion int16
	MaxBatchBytes      int // batches larger than this are answered MESSAGE_TOO_LARGE (0 = unlimited)
}

// Message is a record a partition accepted.
type Message struct {
	Partition int32
	Offset    int64
	Key       []byte
	Value     []byte
	Timestamp int64
}

// Cluster is the fake.
type Cluster struct {
	opts Options

	mu       sync.Mutex
	brokers  []*broker
	leaders  []int32 // partition → broker id (-1 = none)
	logs     [][]Message
	failNext map[int32][]int16 // partition → error codes to answer next
	dropAck  int               // number of upcoming produce requests to append and then cut the connection
	requests map[int16]int
	versions map[int16]int16 // last version seen per API
	authOK   int
	authFail int
}

type broker struct {
	c    *Cluster
	id   int32
	ln   net.Listener
	addr string
	mu   sync.Mutex
	up   bool
	conn map[net.Conn]struct{}
	wg   sync.WaitGroup
}

// New starts the cluster. Partition p is led by broker p % Brokers.
func New(opts Options) (*Cluster, error) {
	if opts.Brokers <= 0 {
		opts.Brokers = 1
	}
	if opts.Partitions <= 0 {
		opts.Partitions = 1
	}
	if opts.MaxProduceVersion == 0 {
		opts.MaxProduceVersion = 8
	}
	if opts.MaxMetadataVersion == 0 {
		opts.MaxMetadataVersion = 8
	}
	if len(opts.Mechanisms) == 0 {
		opts.Mechanisms = []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}
	}
	c := &Cluster{opts: opts, failNext: map[int32][]int16{}, requests: map[int16]int{}, versions: map[int16]int16{}}
	c.leaders = make([]int32, opts.Partitions)
	c.logs = make([][]Message, opts.Partitions)
	for p := range c.leaders {
		c.leaders[p] = int32(p % opts.Brokers)
	}
	for i := 0; i < opts.Brokers; i++ {
		b := &broker{c: c, id: int32(i), conn: map[net.Conn]struct{}{}}
		if err := b.listen("127.0.0.1:0"); err != nil {
			c.Close()
			return nil, err
		}
		c.brokers = append(c.brokers, b)
	}
	return c, nil
}

func (b *broker) listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.ln, b.addr, b.up = ln, ln.Addr().String(), true
	b.mu.Unlock()
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			if b.c.opts.TLS != nil {
				nc = tls.Server(nc, b.c.opts.TLS)
			}
			b.mu.Lock()
			if !b.up {
				b.mu.Unlock()
				nc.Close()
				continue
			}
			b.conn[nc] = struct{}{}
			b.mu.Unlock()
			b.wg.Add(1)
			go func() {
				defer b.wg.Done()
				b.serve(nc)
				b.mu.Lock()
				delete(b.conn, nc)
				b.mu.Unlock()
				nc.Close()
			}()
		}
	}()
	return nil
}

// Addrs returns every broker's address (the bootstrap list).
func (c *Cluster) Addrs() []string {
	out := make([]string, len(c.brokers))
	for i, b := range c.brokers {
		out[i] = b.addr
	}
	return out
}

// Stop takes a broker down: its listener and connections close. Its partitions keep it as leader until
// MoveLeader is called (like a broker that died before the controller noticed).
func (c *Cluster) Stop(id int) {
	b := c.brokers[id]
	b.mu.Lock()
	b.up = false
	ln := b.ln
	for nc := range b.conn {
		nc.Close()
	}
	b.mu.Unlock()
	ln.Close()
	b.wg.Wait()
}

// Start brings a stopped broker back on its old address.
func (c *Cluster) Start(id int) error {
	b := c.brokers[id]
	var err error
	for i := 0; i < 50; i++ { // the port may linger briefly
		if err = b.listen(b.addr); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

// MoveLeader makes broker id the leader of partition (-1 = no leader).
func (c *Cluster) MoveLeader(partition int, id int) {
	c.mu.Lock()
	c.leaders[partition] = int32(id)
	c.mu.Unlock()
}

// FailNext makes the partition answer its next produce requests with the given error codes, in order,
// without appending.
func (c *Cluster) FailNext(partition int, codes ...int16) {
	c.mu.Lock()
	c.failNext[int32(partition)] = append(c.failNext[int32(partition)], codes...)
	c.mu.Unlock()
}

// DropAcks makes the next n produce requests append their records and then close the connection without
// answering — the acknowledgement-lost case that turns a retry into a duplicate.
func (c *Cluster) DropAcks(n int) {
	c.mu.Lock()
	c.dropAck += n
	c.mu.Unlock()
}

// Messages returns a copy of everything appended, partition by partition in offset order.
func (c *Cluster) Messages() []Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Message
	for _, l := range c.logs {
		out = append(out, l...)
	}
	return out
}

// Requests returns how many requests of an API key were served.
func (c *Cluster) Requests(api int16) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests[api]
}

// Version returns the last request version seen for an API key.
func (c *Cluster) Version(api int16) int16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.versions[api]
}

// Auth returns the number of successful and failed SASL authentications.
func (c *Cluster) Auth() (ok, failed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authOK, c.authFail
}

// Close stops every broker.
func (c *Cluster) Close() {
	for i, b := range c.brokers {
		b.mu.Lock()
		up := b.up
		b.mu.Unlock()
		if up {
			c.Stop(i)
		}
	}
}

// ---- wire helpers (independent of package kafka's) ----

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.b) {
		r.err = io.ErrUnexpectedEOF
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}
func (r *reader) i8() int8 {
	if p := r.take(1); p != nil {
		return int8(p[0])
	}
	return 0
}
func (r *reader) i16() int16 {
	if p := r.take(2); p != nil {
		return int16(binary.BigEndian.Uint16(p))
	}
	return 0
}
func (r *reader) i32() int32 {
	if p := r.take(4); p != nil {
		return int32(binary.BigEndian.Uint32(p))
	}
	return 0
}
func (r *reader) str() (string, bool) {
	n := r.i16()
	if n < 0 {
		return "", false
	}
	return string(r.take(int(n))), true
}
func (r *reader) bytes() []byte {
	n := r.i32()
	if n < 0 {
		return nil
	}
	return r.take(int(n))
}

type writer struct{ b []byte }

func (w *writer) i8(v int8)   { w.b = append(w.b, byte(v)) }
func (w *writer) i16(v int16) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *writer) i32(v int32) { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *writer) i64(v int64) { w.b = binary.BigEndian.AppendUint64(w.b, uint64(v)) }
func (w *writer) str(s string) {
	w.i16(int16(len(s)))
	w.b = append(w.b, s...)
}
func (w *writer) nullStr() { w.i16(-1) }
func (w *writer) bytes(p []byte) {
	w.i32(int32(len(p)))
	w.b = append(w.b, p...)
}

// ---- connection ----

type connState struct {
	authed    bool
	mechanism string
	scram     *scramServer
}

func (b *broker) serve(nc net.Conn) {
	st := &connState{authed: b.c.opts.SASLUser == ""}
	for {
		var head [4]byte
		if _, err := io.ReadFull(nc, head[:]); err != nil {
			return
		}
		size := int(int32(binary.BigEndian.Uint32(head[:])))
		if size < 8 || size > 64<<20 {
			return
		}
		msg := make([]byte, size)
		if _, err := io.ReadFull(nc, msg); err != nil {
			return
		}
		r := &reader{b: msg}
		api, version, corr := r.i16(), r.i16(), r.i32()
		_, _ = r.str() // client id
		if r.err != nil {
			return
		}
		b.c.mu.Lock()
		b.c.requests[api]++
		b.c.versions[api] = version
		b.c.mu.Unlock()
		resp, closeAfter, noReply := b.handle(st, api, version, r)
		if noReply {
			return
		}
		out := make([]byte, 8, 8+len(resp))
		binary.BigEndian.PutUint32(out[0:], uint32(4+len(resp)))
		binary.BigEndian.PutUint32(out[4:], uint32(corr))
		out = append(out, resp...)
		if _, err := nc.Write(out); err != nil || closeAfter {
			return
		}
	}
}

func (b *broker) handle(st *connState, api, version int16, r *reader) (resp []byte, closeAfter, noReply bool) {
	w := &writer{}
	switch api {
	case 18: // ApiVersions
		if version != 0 {
			w.i16(35)
			w.i32(0)
			return w.b, false, false
		}
		w.i16(0)
		w.i32(5)
		for _, e := range [][3]int16{{0, 3, b.c.opts.MaxProduceVersion}, {3, 1, b.c.opts.MaxMetadataVersion}, {17, 0, 1}, {18, 0, 3}, {36, 0, 2}} {
			w.i16(e[0])
			w.i16(e[1])
			w.i16(e[2])
		}
		return w.b, false, false
	case 17: // SaslHandshake
		mech, _ := r.str()
		ok := b.c.opts.SASLUser != ""
		if ok {
			ok = false
			for _, m := range b.c.opts.Mechanisms {
				if m == mech {
					ok = true
				}
			}
		}
		if ok {
			w.i16(0)
			st.mechanism = mech
		} else {
			w.i16(33)
		}
		w.i32(int32(len(b.c.opts.Mechanisms)))
		for _, m := range b.c.opts.Mechanisms {
			w.str(m)
		}
		return w.b, false, false
	case 36: // SaslAuthenticate
		token := r.bytes()
		reply, done, err := b.sasl(st, token)
		if err != nil {
			b.c.mu.Lock()
			b.c.authFail++
			b.c.mu.Unlock()
			w.i16(58)
			w.str("Authentication failed: " + err.Error())
			w.bytes(nil)
			if version >= 1 {
				w.i64(0)
			}
			return w.b, true, false
		}
		if done {
			st.authed = true
			b.c.mu.Lock()
			b.c.authOK++
			b.c.mu.Unlock()
		}
		w.i16(0)
		w.nullStr()
		w.bytes(reply)
		if version >= 1 {
			w.i64(0)
		}
		return w.b, false, false
	}
	if !st.authed {
		return nil, false, true // a real broker closes the connection on an unauthenticated request
	}
	switch api {
	case 3:
		return b.metadata(version, r), false, false
	case 0:
		return b.produce(version, r)
	}
	return nil, false, true
}

func (b *broker) metadata(version int16, r *reader) []byte {
	n := r.i32()
	var topics []string
	for i := int32(0); i < n; i++ {
		t, _ := r.str()
		topics = append(topics, t)
	}
	c := b.c
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &writer{}
	if version >= 3 {
		w.i32(0)
	}
	w.i32(int32(len(c.brokers)))
	for _, br := range c.brokers {
		host, port, _ := net.SplitHostPort(br.addr)
		pn, _ := strconv.Atoi(port)
		w.i32(br.id)
		w.str(host)
		w.i32(int32(pn))
		w.nullStr() // rack
	}
	if version >= 2 {
		w.str("fake-cluster")
	}
	w.i32(0) // controller
	w.i32(int32(len(topics)))
	for _, t := range topics {
		if t != c.opts.Topic {
			w.i16(3) // UNKNOWN_TOPIC_OR_PARTITION
			w.str(t)
			w.i8(0)
			w.i32(0)
		} else {
			w.i16(0)
			w.str(t)
			w.i8(0)
			w.i32(int32(len(c.leaders)))
			for p, leader := range c.leaders {
				if leader < 0 {
					w.i16(5) // LEADER_NOT_AVAILABLE
				} else {
					w.i16(0)
				}
				w.i32(int32(p))
				w.i32(leader)
				if version >= 7 {
					w.i32(0)
				}
				w.i32(1)
				w.i32(max(leader, 0))
				w.i32(1)
				w.i32(max(leader, 0))
				if version >= 5 {
					w.i32(0)
				}
			}
		}
		if version >= 8 {
			w.i32(0)
		}
	}
	if version >= 8 {
		w.i32(0)
	}
	return w.b
}

func (b *broker) produce(version int16, r *reader) (resp []byte, closeAfter, noReply bool) {
	if version < 3 || version > b.c.opts.MaxProduceVersion {
		return nil, false, true
	}
	if _, ok := r.str(); ok { // transactional id must be null
		return nil, false, true
	}
	acks := r.i16()
	_ = r.i32() // timeout
	if acks != 1 && acks != -1 {
		return nil, false, true
	}
	c := b.c
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &writer{}
	nt := r.i32()
	w.i32(nt)
	for i := int32(0); i < nt; i++ {
		topic, _ := r.str()
		np := r.i32()
		w.str(topic)
		w.i32(np)
		for j := int32(0); j < np; j++ {
			part := r.i32()
			data := r.bytes()
			if r.err != nil {
				return nil, false, true
			}
			code, base := int16(0), int64(-1)
			switch {
			case topic != c.opts.Topic || part < 0 || int(part) >= len(c.leaders):
				code = 3
			case c.leaders[part] != b.id:
				code = 6
			case len(c.failNext[part]) > 0:
				code = c.failNext[part][0]
				c.failNext[part] = c.failNext[part][1:]
			case c.opts.MaxBatchBytes > 0 && len(data) > c.opts.MaxBatchBytes:
				code = 10
			default:
				batches, err := kafka.DecodeBatches(data)
				if err != nil || len(batches) != 1 {
					code = 2
					break
				}
				base = int64(len(c.logs[part]))
				for _, rec := range batches[0].Records {
					c.logs[part] = append(c.logs[part], Message{Partition: part, Offset: int64(len(c.logs[part])),
						Key: rec.Key, Value: rec.Value, Timestamp: rec.Timestamp})
				}
			}
			w.i32(part)
			w.i16(code)
			w.i64(base)
			w.i64(-1)
			if version >= 5 {
				w.i64(0)
			}
			if version >= 8 {
				w.i32(0)
				w.nullStr()
			}
		}
	}
	w.i32(0) // throttle
	if r.err != nil || len(r.b) != 0 {
		return nil, false, true
	}
	if c.dropAck > 0 {
		c.dropAck--
		return nil, false, true
	}
	return w.b, false, false
}

// ---- SASL server side ----

func (b *broker) sasl(st *connState, token []byte) (reply []byte, done bool, err error) {
	o := b.c.opts
	switch st.mechanism {
	case "PLAIN":
		parts := bytes.Split(token, []byte{0})
		if len(parts) != 3 || string(parts[1]) != o.SASLUser || !hmac.Equal(parts[2], []byte(o.SASLPassword)) {
			return nil, false, errors.New("invalid username or password")
		}
		return nil, true, nil
	case "SCRAM-SHA-256", "SCRAM-SHA-512":
		if st.scram == nil {
			st.scram = &scramServer{user: o.SASLUser, password: o.SASLPassword, newHash: sha256.New, size: sha256.Size}
			if st.mechanism == "SCRAM-SHA-512" {
				st.scram.newHash, st.scram.size = sha512.New, sha512.Size
			}
			reply, err = st.scram.first(token)
			return reply, false, err
		}
		reply, err = st.scram.final(token)
		return reply, err == nil, err
	}
	return nil, false, errors.New("no SASL handshake")
}

type scramServer struct {
	user, password string
	newHash        func() hash.Hash
	size           int
	firstBare      string
	serverFirst    string
	nonce          string
	salt           []byte
}

func (s *scramServer) mac(key []byte, msg string) []byte {
	m := hmac.New(s.newHash, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (s *scramServer) first(msg []byte) ([]byte, error) {
	text := string(msg)
	if !strings.HasPrefix(text, "n,,") {
		return nil, errors.New("unsupported gs2 header")
	}
	s.firstBare = text[3:]
	var user, cnonce string
	for _, f := range strings.Split(s.firstBare, ",") {
		if strings.HasPrefix(f, "n=") {
			user = strings.NewReplacer("=2C", ",", "=3D", "=").Replace(f[2:])
		}
		if strings.HasPrefix(f, "r=") {
			cnonce = f[2:]
		}
	}
	if user != s.user || cnonce == "" {
		return nil, errors.New("unknown user")
	}
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	s.nonce = cnonce + base64.RawStdEncoding.EncodeToString(raw[:])
	s.salt = raw[:8]
	s.serverFirst = fmt.Sprintf("r=%s,s=%s,i=4096", s.nonce, base64.StdEncoding.EncodeToString(s.salt))
	return []byte(s.serverFirst), nil
}

func (s *scramServer) final(msg []byte) ([]byte, error) {
	text := string(msg)
	idx := strings.LastIndex(text, ",p=")
	if idx < 0 {
		return nil, errors.New("no proof")
	}
	withoutProof := text[:idx]
	proof, err := base64.StdEncoding.DecodeString(text[idx+3:])
	if err != nil || withoutProof != "c=biws,r="+s.nonce {
		return nil, errors.New("bad client-final")
	}
	salted, _ := pbkdf2.Key(s.newHash, s.password, s.salt, 4096, s.size)
	clientKey := s.mac(salted, "Client Key")
	h := s.newHash()
	h.Write(clientKey)
	storedKey := h.Sum(nil)
	authMsg := s.firstBare + "," + s.serverFirst + "," + withoutProof
	sig := s.mac(storedKey, authMsg)
	if len(proof) != len(sig) {
		return nil, errors.New("bad proof")
	}
	recovered := make([]byte, len(proof))
	for i := range proof {
		recovered[i] = proof[i] ^ sig[i]
	}
	h = s.newHash()
	h.Write(recovered)
	if !hmac.Equal(h.Sum(nil), storedKey) {
		return nil, errors.New("invalid proof")
	}
	serverSig := s.mac(s.mac(salted, "Server Key"), authMsg)
	return []byte("v=" + base64.StdEncoding.EncodeToString(serverSig)), nil
}
