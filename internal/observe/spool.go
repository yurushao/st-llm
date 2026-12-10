package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// Spool segment kinds. Records in a "batch" segment were already handed to the sinks before the store write
// failed; records in an "overflow" segment bypassed the queue and still need sink delivery on replay.
const (
	spoolBatch    = "b"
	spoolOverflow = "o"
)

const (
	defaultSpoolMaxBytes = 1 << 30
	spoolSegmentBytes    = 8 << 20
)

var reSpoolFile = regexp.MustCompile(`^spool-\d{20}-\d{6}-([bo])\.jsonl$`)

// segment is the file currently being appended to for one kind.
type segment struct {
	name    string
	kind    string
	f       *os.File
	written atomic.Int64 // bytes written (guarded by spool.mu for writes)

	syncMu sync.Mutex // serializes fsync (group commit) and close
	synced int64
	closed bool
}

// spool is a directory of JSONL segments holding spend records the store could not take.
// Appends are fsync'd before returning; concurrent appenders share fsyncs (group commit).
type spool struct {
	dir      string
	maxBytes int64
	onEvict  func(file string, records int)

	mu     sync.Mutex
	active map[string]*segment // by kind
	sizes  map[string]int64    // every segment on disk, active ones included
	total  int64
	seq    int
	closed bool
}

func openSpool(dir string, maxBytes int64, onEvict func(string, int)) (*spool, error) {
	if maxBytes <= 0 {
		maxBytes = defaultSpoolMaxBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{dir: dir, maxBytes: maxBytes, onEvict: onEvict, active: map[string]*segment{}, sizes: map[string]int64{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !reSpoolFile.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.Size() == 0 { // leftover of a crash between create and first write
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		s.sizes[e.Name()] = info.Size()
		s.total += info.Size()
	}
	return s, nil
}

// encodeLogs renders logs as JSONL.
func encodeLogs(logs []core.SpendLog) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for i := range logs {
		if err := enc.Encode(&logs[i]); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// Append durably stores logs in the active segment of the given kind.
func (s *spool) Append(kind string, logs []core.SpendLog) error {
	if len(logs) == 0 {
		return nil
	}
	data, err := encodeLogs(logs)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("spool closed")
	}
	seg := s.active[kind]
	if seg != nil && seg.written.Load()+int64(len(data)) > spoolSegmentBytes {
		s.sealLocked(kind)
		seg = nil
	}
	if seg == nil {
		if seg, err = s.newSegmentLocked(kind); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	n, werr := seg.f.Write(data)
	if n > 0 {
		seg.written.Add(int64(n))
		s.sizes[seg.name] += int64(n)
		s.total += int64(n)
	}
	if werr != nil {
		// The segment may now end in a torn line; seal it so later records start in a clean file.
		// Replay skips unparsable lines.
		s.sealLocked(kind)
		s.mu.Unlock()
		return werr
	}
	target := seg.written.Load()
	s.enforceCapLocked()
	s.mu.Unlock()

	return seg.syncTo(target)
}

// syncTo makes sure the first target bytes of the segment are on stable storage.
func (g *segment) syncTo(target int64) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	if g.closed || g.synced >= target {
		return nil // close() syncs before closing
	}
	upTo := g.written.Load()
	if err := g.f.Sync(); err != nil {
		return err
	}
	g.synced = upTo
	return nil
}

func (g *segment) close() error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	err := g.f.Sync()
	if cerr := g.f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (s *spool) newSegmentLocked(kind string) (*segment, error) {
	s.seq++
	name := fmt.Sprintf("spool-%020d-%06d-%s.jsonl", time.Now().UnixNano(), s.seq%1000000, kind)
	f, err := os.OpenFile(filepath.Join(s.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	seg := &segment{name: name, kind: kind, f: f}
	s.active[kind] = seg
	s.sizes[name] = 0
	syncDir(s.dir)
	return seg, nil
}

// sealLocked closes the active segment of a kind, making it eligible for replay.
func (s *spool) sealLocked(kind string) {
	seg := s.active[kind]
	if seg == nil {
		return
	}
	delete(s.active, kind)
	_ = seg.close()
	if s.sizes[seg.name] == 0 {
		delete(s.sizes, seg.name)
		_ = os.Remove(filepath.Join(s.dir, seg.name))
	}
}

func (s *spool) isActiveLocked(name string) bool {
	for _, seg := range s.active {
		if seg.name == name {
			return true
		}
	}
	return false
}

// enforceCapLocked drops the oldest sealed segments while the spool exceeds its byte budget.
func (s *spool) enforceCapLocked() {
	if s.total <= s.maxBytes {
		return
	}
	names := s.sealedLocked()
	if len(names) == 0 {
		// Only active segments exist: seal them so the next append can evict them if still over budget.
		for kind := range s.active {
			s.sealLocked(kind)
		}
		return
	}
	for _, name := range names {
		if s.total <= s.maxBytes {
			break
		}
		path := filepath.Join(s.dir, name)
		records := 0
		if data, err := os.ReadFile(path); err == nil {
			records = bytes.Count(data, []byte{'\n'})
		}
		s.removeLocked(name)
		if s.onEvict != nil {
			s.onEvict(name, records)
		}
	}
}

func (s *spool) sealedLocked() []string {
	names := make([]string, 0, len(s.sizes))
	for name := range s.sizes {
		if !s.isActiveLocked(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names) // zero-padded timestamps: lexical order is age order
	return names
}

func (s *spool) removeLocked(name string) {
	if size, ok := s.sizes[name]; ok {
		s.total -= size
		delete(s.sizes, name)
	}
	_ = os.Remove(filepath.Join(s.dir, name))
}

// Sealed returns all replayable segments, oldest first. With sealActive it first seals the segments still
// being appended to, so their records become replayable too.
func (s *spool) Sealed(sealActive bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sealActive {
		for kind := range s.active {
			s.sealLocked(kind)
		}
	}
	return s.sealedLocked()
}

// Remove deletes a fully replayed segment.
func (s *spool) Remove(name string) {
	s.mu.Lock()
	s.removeLocked(name)
	s.mu.Unlock()
	syncDir(s.dir)
}

// Read loads a sealed segment. Unparsable lines (torn writes) are counted in corrupt and skipped.
// ok is false when the segment no longer exists (evicted concurrently).
func (s *spool) Read(name string) (logs []core.SpendLog, corrupt int, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, true, err
	}
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var l core.SpendLog
		if json.Unmarshal(line, &l) != nil {
			corrupt++
			continue
		}
		logs = append(logs, l)
	}
	return logs, corrupt, true, nil
}

// Pending reports the number of segments and bytes currently on disk.
func (s *spool) Pending() (files int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sizes), s.total
}

// Close seals the active segments; the files stay on disk for the next start.
func (s *spool) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for kind := range s.active {
		s.sealLocked(kind)
	}
}

func spoolKind(name string) string {
	if m := reSpoolFile.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return spoolBatch
}

// syncDir fsyncs a directory so created/removed entries survive a crash (best effort; unsupported on Windows).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
