package secure

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IPSet is an immutable IP allow-list. Entries are single IPs or CIDRs (v4/v6).
type IPSet struct {
	prefixes []netip.Prefix
}

// ParseCIDRs builds an IPSet. Blank entries are skipped; invalid entries → error.
// IPv4-mapped IPv6 entries are normalised to IPv4.
func ParseCIDRs(entries []string) (*IPSet, error) {
	s := &IPSet{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("无效的 IP 网段 %q", e)
			}
			if a := p.Addr(); a.Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("无效的 IP 网段 %q", e)
				}
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
			}
			s.prefixes = append(s.prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil {
			return nil, fmt.Errorf("无效的 IP 地址 %q", e)
		}
		a = a.Unmap().WithZone("")
		s.prefixes = append(s.prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return s, nil
}

// Contains reports whether ip (a textual IP, optionally "ip:port" / "[ip]:port") is in the set.
// A nil or empty set contains nothing; callers treat "no list configured" separately.
func (s *IPSet) Contains(ip string) bool {
	if s == nil || len(s.prefixes) == 0 {
		return false
	}
	a, ok := parseIP(ip)
	if !ok {
		return false
	}
	return s.containsAddr(a)
}

func (s *IPSet) containsAddr(a netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Empty reports whether the set has no entries (also true for nil).
func (s *IPSet) Empty() bool { return s == nil || len(s.prefixes) == 0 }

// parseIP parses "ip", "ip:port" or "[ip]:port", unmapping IPv4-in-IPv6 and dropping zones.
func parseIP(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			return a.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// ClientIP extracts the caller IP: RemoteAddr unless it is inside trusted, in which case the
// right-most untrusted X-Forwarded-For entry is used (falling back to X-Real-IP). Forwarded headers
// from untrusted peers are never consulted, so a client cannot spoof its address by sending them.
//
// When every X-Forwarded-For hop is itself a trusted proxy the left-most hop is returned (the request
// originated inside the trusted network). A malformed X-Forwarded-For entry stops the walk: everything
// to its left is attacker-controllable, so the nearest valid hop seen so far (or the peer) is used.
func ClientIP(r *http.Request, trusted *IPSet) string {
	remote, ok := parseIP(r.RemoteAddr)
	if !ok {
		// Not an IP (e.g. unix socket "@"); return the raw host part without consulting headers.
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			return host
		}
		return r.RemoteAddr
	}
	if trusted.Empty() || !trusted.containsAddr(remote) {
		return remote.String()
	}
	last := netip.Addr{} // nearest valid (trusted) hop seen while walking right-to-left
	sawXFF := false
	lines := r.Header.Values("X-Forwarded-For")
walk:
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		for len(line) > 0 {
			var part string
			if j := strings.LastIndexByte(line, ','); j >= 0 {
				part, line = line[j+1:], line[:j]
			} else {
				part, line = line, ""
			}
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			sawXFF = true
			a, ok := parseIP(part)
			if !ok {
				break walk
			}
			if !trusted.containsAddr(a) {
				return a.String()
			}
			last = a
		}
	}
	if !sawXFF {
		if a, ok := parseIP(r.Header.Get("X-Real-IP")); ok {
			return a.String()
		}
	}
	if last.IsValid() {
		return last.String()
	}
	return remote.String()
}
