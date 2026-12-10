// Package secretmgr resolves secret references of the form
//
//	<scheme>/<path>#<field>
//
// against external secret managers (HashiCorp Vault KV v2, 阿里云 KMS 凭据管家). The scheme is the
// name a manager was registered under; path and field are interpreted by the manager.
//
// Design rules shared by every backend:
//   - values are cached for a bounded time and refreshed in the background;
//   - the first read of a path fails closed (the error is returned, nothing is guessed);
//   - once a path has been read successfully, later failures serve the last good value
//     (keep-last-good) and are logged: a secret manager outage never empties a credential;
//   - an empty value is an error, never a result;
//   - secret values and access tokens never appear in errors or logs.
//
// Only the standard library is used.
package secretmgr

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Resolver reads secrets from one secret manager.
type Resolver interface {
	// Scheme is the reference prefix this resolver serves.
	Scheme() string
	// Resolve returns the value of field in the secret at path. It never returns ("", nil).
	Resolve(ctx context.Context, path, field string) (string, error)
	// Close releases background resources. The resolver must not be used afterwards.
	Close()
}

// Versioned is implemented by resolvers that notice value changes in the background: Version
// increases every time a refresh observes a value different from the cached one.
type Versioned interface{ Version() uint64 }

// ErrNotFound reports that the secret (or the field) does not exist.
var ErrNotFound = errors.New("secret not found")

// RawField addresses the whole secret payload for backends whose secrets are plain strings.
const RawField = "_raw"

var (
	reScheme = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	rePath   = regexp.MustCompile(`^[A-Za-z0-9_.@:=+-]+(/[A-Za-z0-9_.@:=+-]+)*$`)
	reField  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// ValidScheme reports whether s may be used as a manager name.
func ValidScheme(s string) bool { return reScheme.MatchString(s) && s != "os.environ" }

// ParseRef splits "<scheme>/<path>#<field>". The match is strict on purpose so that ordinary
// configuration values (model ids such as "vault/some-model", URLs, ...) are never mistaken for a
// reference: the scheme is lower-case, the path has no empty, "." or ".." segment and no characters
// outside [A-Za-z0-9_.@:=+-], and "#<field>" is mandatory.
func ParseRef(s string) (scheme, path, field string, ok bool) {
	if len(s) > 1024 {
		return "", "", "", false
	}
	rest, field, found := strings.Cut(s, "#")
	if !found || !reField.MatchString(field) {
		return "", "", "", false
	}
	scheme, path, found = strings.Cut(rest, "/")
	if !found || !reScheme.MatchString(scheme) || !rePath.MatchString(path) {
		return "", "", "", false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return "", "", "", false
		}
	}
	return scheme, path, field, true
}

// Registry maps schemes to resolvers and carries the policy for references that arrive through
// the management API. A nil *Registry is valid: it knows no scheme.
type Registry struct {
	resolvers map[string]Resolver
	// adminPrefixes restricts, per scheme, the paths the management API may reference
	// (nil entry = any path that is not protected).
	adminPrefixes map[string][]string

	mu        sync.RWMutex
	protected map[string]struct{} // "scheme/path" of secrets the gateway itself depends on
}

// NewRegistry builds a registry. Resolvers are not owned: Close on the registry is not provided
// because resolvers are usually shared through a Pool.
func NewRegistry(resolvers ...Resolver) (*Registry, error) {
	r := &Registry{resolvers: map[string]Resolver{}, adminPrefixes: map[string][]string{}, protected: map[string]struct{}{}}
	for _, res := range resolvers {
		s := res.Scheme()
		if !ValidScheme(s) {
			return nil, fmt.Errorf("secretmgr: invalid scheme %q", s)
		}
		if _, dup := r.resolvers[s]; dup {
			return nil, fmt.Errorf("secretmgr: duplicate scheme %q", s)
		}
		r.resolvers[s] = res
	}
	return r, nil
}

// Schemes lists the registered schemes, sorted.
func (r *Registry) Schemes() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.resolvers))
	for s := range r.resolvers {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Has reports whether scheme is registered.
func (r *Registry) Has(scheme string) bool {
	if r == nil {
		return false
	}
	_, ok := r.resolvers[scheme]
	return ok
}

// IsRef reports whether s is a well-formed reference to a registered scheme.
func (r *Registry) IsRef(s string) bool {
	if r == nil || len(r.resolvers) == 0 {
		return false
	}
	scheme, _, _, ok := ParseRef(s)
	return ok && r.Has(scheme)
}

// Resolve resolves a full reference.
func (r *Registry) Resolve(ctx context.Context, ref string) (string, error) {
	scheme, path, field, ok := ParseRef(ref)
	if !ok || !r.Has(scheme) {
		return "", fmt.Errorf("secretmgr: not a reference to a configured secret manager")
	}
	v, err := r.resolvers[scheme].Resolve(ctx, path, field)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("%s: secret value is empty", scheme)
	}
	return v, nil
}

// Version sums the versions of all resolvers; it changes when any background refresh saw a new value.
func (r *Registry) Version() uint64 {
	if r == nil {
		return 0
	}
	var v uint64
	for _, res := range r.resolvers {
		if vr, ok := res.(Versioned); ok {
			v += vr.Version()
		}
	}
	return v
}

// Protect marks the secret a reference points at as one the gateway itself depends on (master key,
// database credentials, ...): the management API can then never reference any field of it.
func (r *Registry) Protect(ref string) {
	if r == nil {
		return
	}
	if scheme, path, _, ok := ParseRef(ref); ok {
		r.mu.Lock()
		r.protected[scheme+"/"+path] = struct{}{}
		r.mu.Unlock()
	}
}

// SetAdminPrefixes restricts the paths the management API may reference for scheme. An empty
// list removes the restriction (protected secrets stay excluded).
func (r *Registry) SetAdminPrefixes(scheme string, prefixes []string) {
	if r == nil {
		return
	}
	if len(prefixes) == 0 {
		delete(r.adminPrefixes, scheme)
		return
	}
	r.adminPrefixes[scheme] = append([]string(nil), prefixes...)
}

// AdminAllowed reports whether a reference may be stored through the management API: it must not
// point at a protected secret and must be under an allowed prefix when the manager declares any.
func (r *Registry) AdminAllowed(ref string) error {
	scheme, path, _, ok := ParseRef(ref)
	if !ok || !r.Has(scheme) {
		return errors.New("not a reference to a configured secret manager")
	}
	r.mu.RLock()
	_, prot := r.protected[scheme+"/"+path]
	r.mu.RUnlock()
	if prot {
		return errors.New("the referenced secret is used by the gateway itself")
	}
	if list, restricted := r.adminPrefixes[scheme]; restricted {
		for _, p := range list {
			p = strings.Trim(p, "/")
			if p != "" && (path == p || strings.HasPrefix(path, p+"/")) {
				return nil
			}
		}
		return errors.New("the path is outside admin_api_prefixes of this secret manager")
	}
	return nil
}

// Pool shares resolvers between successive configuration loads, keyed by a fingerprint of the
// manager's configuration, so that caches and last-good values survive a reload. When more than
// max resolvers are pooled the least recently requested one is closed.
type Pool struct {
	mu    sync.Mutex
	max   int
	seq   uint64
	items map[string]*poolItem
}

type poolItem struct {
	res  Resolver
	used uint64
}

// NewPool returns a pool holding at most max resolvers (minimum 1).
func NewPool(max int) *Pool {
	if max < 1 {
		max = 1
	}
	return &Pool{max: max, items: map[string]*poolItem{}}
}

// Get returns the resolver stored under key, building it on first use.
func (p *Pool) Get(key string, build func() (Resolver, error)) (Resolver, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	if it, ok := p.items[key]; ok {
		it.used = p.seq
		return it.res, nil
	}
	res, err := build()
	if err != nil {
		return nil, err
	}
	p.items[key] = &poolItem{res: res, used: p.seq}
	for len(p.items) > p.max {
		oldestKey, oldest := "", uint64(0)
		for k, it := range p.items {
			if oldestKey == "" || it.used < oldest {
				oldestKey, oldest = k, it.used
			}
		}
		p.items[oldestKey].res.Close()
		delete(p.items, oldestKey)
	}
	return res, nil
}

// Len reports the number of pooled resolvers.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.items)
}
