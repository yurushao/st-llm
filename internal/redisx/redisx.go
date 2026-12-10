// Package redisx builds redis clients from a single URL and offers a tiny circuit breaker shared by the
// redis-backed rate limiter and response cache.
//
// Supported URL forms:
//
//	redis://[user:pass@]host:port[/db]                          single node, plain TCP
//	rediss://[user:pass@]host:port[/db]                         single node, TLS
//	redis-cluster://[user:pass@]h1:p,h2:p,...                   redis cluster (rediss-cluster:// for TLS)
//	redis-sentinel://[user:pass@|pass@]h1:p,h2:p/mastername[/db]  sentinel (rediss-sentinel:// for TLS)
//
// In the multi-host forms the userinfo may be "user:pass" or just "pass"; it must be percent-encoded when it
// contains reserved characters (@ : / ?). Query parameters understood by the multi-host forms:
//
//	sentinel_username, sentinel_password   credentials for the sentinels themselves
//	pool_size                              connection pool size per node
//	skip_verify=true                       disable TLS certificate verification (testing only)
//
// The single node forms are parsed by go-redis (redis.ParseURL) and accept its query parameters
// (dial_timeout, read_timeout, pool_size, ...); explicit parameters win over the defaults set here.
//
// Errors returned by New never contain the URL or its credentials.
package redisx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Defaults applied to every client. They are deliberately tight: the gateway's hot path (rate limiting,
// cache lookups) must degrade quickly when redis is slow rather than queue requests behind it.
const (
	dialTimeout     = 3 * time.Second
	readTimeout     = 2 * time.Second
	writeTimeout    = 2 * time.Second
	poolTimeout     = 3 * time.Second
	connMaxIdleTime = 5 * time.Minute
	maxRetries      = 1
	// dialerRetries: go-redis retries a failed dial 5 times with a 100ms backoff by default, which turns
	// every command against a dead redis into a ~0.5s stall. Fail fast instead; callers have breakers.
	dialerRetries = 1
	pingTimeout   = 5 * time.Second
)

func defaultPoolSize() int {
	n := 16 * runtime.GOMAXPROCS(0)
	if n < 32 {
		n = 32
	}
	if n > 512 {
		n = 512
	}
	return n
}

// New parses the URL (see the package documentation for the accepted forms), applies timeouts and pool
// sizing, and verifies connectivity with PING. The caller owns the returned client and must Close it.
func New(ctx context.Context, rawURL string) (redis.UniversalClient, error) {
	c, err := build(rawURL)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := c.Ping(pctx).Err(); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("redisx: ping failed: %w", err)
	}
	return c, nil
}

// build constructs the client without touching the network.
func build(rawURL string) (redis.UniversalClient, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(rawURL), "://")
	if !ok {
		return nil, errors.New("redisx: invalid redis url: missing scheme")
	}
	switch strings.ToLower(scheme) {
	case "redis", "rediss":
		return buildSingle(strings.ToLower(scheme) + "://" + rest)
	case "redis-cluster", "rediss-cluster":
		return buildCluster(rest, strings.HasPrefix(strings.ToLower(scheme), "rediss"))
	case "redis-sentinel", "rediss-sentinel":
		return buildSentinel(rest, strings.HasPrefix(strings.ToLower(scheme), "rediss"))
	default:
		return nil, fmt.Errorf("redisx: unsupported redis url scheme %q", scheme)
	}
}

func buildSingle(rawURL string) (redis.UniversalClient, error) {
	opt, err := redis.ParseURL(rawURL)
	if err != nil {
		// The go-redis error may quote the URL (and therefore the password): do not wrap it.
		return nil, errors.New("redisx: invalid redis url (expected redis://[user:pass@]host:port[/db])")
	}
	q := queryOf(rawURL)
	if !q.Has("dial_timeout") {
		opt.DialTimeout = dialTimeout
	}
	if !q.Has("read_timeout") {
		opt.ReadTimeout = readTimeout
	}
	if !q.Has("write_timeout") {
		opt.WriteTimeout = writeTimeout
	}
	if !q.Has("pool_timeout") {
		opt.PoolTimeout = poolTimeout
	}
	if !q.Has("pool_size") {
		opt.PoolSize = defaultPoolSize()
	}
	if !q.Has("max_retries") {
		opt.MaxRetries = maxRetries
	}
	if !q.Has("dialer_retries") {
		opt.DialerRetries = dialerRetries
	}
	if !q.Has("conn_max_idle_time") && !q.Has("idle_timeout") {
		opt.ConnMaxIdleTime = connMaxIdleTime
	}
	if opt.TLSConfig != nil && opt.TLSConfig.MinVersion == 0 {
		opt.TLSConfig.MinVersion = tls.VersionTLS12
	}
	return redis.NewClient(opt), nil
}

func queryOf(rawURL string) url.Values {
	_, qs, _ := strings.Cut(rawURL, "?")
	q, _ := url.ParseQuery(qs)
	if q == nil {
		q = url.Values{}
	}
	return q
}

// multi is the parsed form of the multi-host URLs.
type multi struct {
	user, pass string
	addrs      []string
	path       []string // path segments after the host list
	query      url.Values
}

func parseMulti(rest string) (*multi, error) {
	m := &multi{}
	rest, qs, _ := strings.Cut(rest, "?")
	q, err := url.ParseQuery(qs)
	if err != nil {
		return nil, errors.New("redisx: invalid redis url: malformed query")
	}
	m.query = q
	hostpart, path, _ := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(hostpart, '@'); i >= 0 {
		ui := hostpart[:i]
		hostpart = hostpart[i+1:]
		u, p, hasColon := strings.Cut(ui, ":")
		if !hasColon {
			u, p = "", ui // password-only form
		}
		if m.user, err = url.PathUnescape(u); err != nil {
			return nil, errors.New("redisx: invalid redis url: malformed username")
		}
		if m.pass, err = url.PathUnescape(p); err != nil {
			return nil, errors.New("redisx: invalid redis url: malformed password")
		}
	}
	for _, a := range strings.Split(hostpart, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			// No port given: fall back to the default port.
			host, port = strings.Trim(a, "[]"), ""
		}
		if host == "" {
			return nil, errors.New("redisx: invalid redis url: empty host")
		}
		if port == "" {
			port = "6379"
		}
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			return nil, errors.New("redisx: invalid redis url: bad port")
		}
		m.addrs = append(m.addrs, net.JoinHostPort(host, port))
	}
	if len(m.addrs) == 0 {
		return nil, errors.New("redisx: invalid redis url: no hosts")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg != "" {
			s, err := url.PathUnescape(seg)
			if err != nil {
				return nil, errors.New("redisx: invalid redis url: malformed path")
			}
			m.path = append(m.path, s)
		}
	}
	return m, nil
}

func (m *multi) poolSize() (int, error) {
	if s := m.query.Get("pool_size"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			return 0, errors.New("redisx: invalid redis url: bad pool_size")
		}
		return n, nil
	}
	return defaultPoolSize(), nil
}

func (m *multi) tlsConfig(useTLS bool) *tls.Config {
	if !useTLS {
		return nil
	}
	host, _, _ := net.SplitHostPort(m.addrs[0])
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: m.query.Get("skip_verify") == "true", //nolint:gosec // explicit opt-in
	}
}

func buildCluster(rest string, useTLS bool) (redis.UniversalClient, error) {
	m, err := parseMulti(rest)
	if err != nil {
		return nil, err
	}
	if len(m.path) > 0 {
		return nil, errors.New("redisx: invalid redis url: redis-cluster does not take a path (no db selection)")
	}
	ps, err := m.poolSize()
	if err != nil {
		return nil, err
	}
	opt := &redis.ClusterOptions{
		Addrs:           m.addrs,
		Username:        m.user,
		Password:        m.pass,
		DialTimeout:     dialTimeout,
		ReadTimeout:     readTimeout,
		WriteTimeout:    writeTimeout,
		PoolTimeout:     poolTimeout,
		PoolSize:        ps,
		MaxRetries:      maxRetries,
		DialerRetries:   dialerRetries,
		ConnMaxIdleTime: connMaxIdleTime,
		TLSConfig:       m.tlsConfig(useTLS),
	}
	if opt.TLSConfig != nil {
		// Cluster nodes have different host names; let crypto/tls derive ServerName per connection.
		opt.TLSConfig.ServerName = ""
	}
	return redis.NewClusterClient(opt), nil
}

func buildSentinel(rest string, useTLS bool) (redis.UniversalClient, error) {
	m, err := parseMulti(rest)
	if err != nil {
		return nil, err
	}
	if len(m.path) < 1 || len(m.path) > 2 {
		return nil, errors.New("redisx: invalid redis url: expected redis-sentinel://[pass@]h1:p,h2:p/mastername[/db]")
	}
	db := 0
	if len(m.path) == 2 {
		if db, err = strconv.Atoi(m.path[1]); err != nil || db < 0 {
			return nil, errors.New("redisx: invalid redis url: bad db number")
		}
	}
	ps, err := m.poolSize()
	if err != nil {
		return nil, err
	}
	opt := &redis.FailoverOptions{
		MasterName:       m.path[0],
		SentinelAddrs:    m.addrs,
		SentinelUsername: m.query.Get("sentinel_username"),
		SentinelPassword: m.query.Get("sentinel_password"),
		Username:         m.user,
		Password:         m.pass,
		DB:               db,
		DialTimeout:      dialTimeout,
		ReadTimeout:      readTimeout,
		WriteTimeout:     writeTimeout,
		PoolTimeout:      poolTimeout,
		PoolSize:         ps,
		MaxRetries:       maxRetries,
		DialerRetries:    dialerRetries,
		ConnMaxIdleTime:  connMaxIdleTime,
		TLSConfig:        m.tlsConfig(useTLS),
	}
	if opt.TLSConfig != nil {
		// The master address is discovered at runtime; ServerName must follow it.
		opt.TLSConfig.ServerName = ""
	}
	return redis.NewFailoverClient(opt), nil
}
