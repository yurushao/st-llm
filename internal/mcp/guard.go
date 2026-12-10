package mcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"stllm/internal/secure"
)

// GuardPolicy is the outbound address policy of one upstream MCP server. An MCP server URL is an SSRF vector
// exactly like a model api_base: the policy is checked when the URL is saved (CheckURL) and again on every
// connection at dial time (Control), which closes the DNS-rebinding window of a validate-then-connect check.
//
// Link-local addresses (including the 169.254.169.254 / 100.100.100.200 cloud metadata endpoints),
// unspecified, multicast and broadcast addresses are refused under every policy.
type GuardPolicy struct {
	AllowPrivate  bool // RFC 1918, CGNAT, IPv6 unique-local
	AllowLoopback bool // 127.0.0.0/8, ::1, "localhost"
}

// TrustedPolicy is the policy of servers declared in the config file.
var TrustedPolicy = GuardPolicy{AllowPrivate: true, AllowLoopback: true}

var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")

	alwaysRefused = secure.DialControl(true)  // link-local, metadata, unspecified, multicast
	publicOnly    = secure.DialControl(false) // additionally loopback and private ranges
)

// lookupHost resolves a host name; replaceable in tests.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func isLoopback(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() {
		return true
	}
	if a.Is6() {
		b := a.As16()
		switch {
		case nat64.Contains(a):
			return isLoopback(netip.AddrFrom4([4]byte(b[12:16])))
		case sixToFour.Contains(a):
			return isLoopback(netip.AddrFrom4([4]byte(b[2:6])))
		}
	}
	return false
}

// CheckAddr applies the policy to one address.
func (p GuardPolicy) CheckAddr(a netip.Addr) error {
	probe := netip.AddrPortFrom(a.Unmap().WithZone(""), 1).String()
	if err := alwaysRefused("tcp", probe, nil); err != nil {
		return err
	}
	if publicOnly("tcp", probe, nil) == nil {
		return nil // a public address
	}
	if isLoopback(a) {
		if p.AllowLoopback {
			return nil
		}
		return errors.New("本机回环地址不被允许")
	}
	if p.AllowPrivate {
		return nil
	}
	return errors.New("内网地址不被允许")
}

// Control is the net.Dialer.Control hook enforcing the policy on the address actually being connected to.
func (p GuardPolicy) Control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("拒绝连接 %s", address)
	}
	if err := p.CheckAddr(ap.Addr()); err != nil {
		return fmt.Errorf("拒绝连接 %s: %w", address, err)
	}
	return nil
}

// CheckURL validates an MCP server URL against the policy: http/https only, no userinfo, and neither the
// literal host nor any address it currently resolves to may be refused. A name that does not resolve right
// now passes (the dial-time Control still applies).
func (p GuardPolicy) CheckURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("url 不是合法的 URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("url 仅支持 http 或 https 协议")
	}
	if u.User != nil {
		return errors.New("url 不允许包含用户名或密码")
	}
	if u.Hostname() == "" {
		return errors.New("url 缺少主机名")
	}
	if p := u.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr != nil || n <= 0 || n > 65535 {
			return errors.New("url 端口无效")
		}
	}
	if u.Fragment != "" {
		return errors.New("url 不允许包含 fragment")
	}
	host := u.Hostname()
	if a, perr := netip.ParseAddr(host); perr == nil {
		if cerr := p.CheckAddr(a); cerr != nil {
			return fmt.Errorf("url 指向的地址 %s 不被允许: %w", a.Unmap().WithZone(""), cerr)
		}
		return nil
	}
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		if !p.AllowLoopback {
			return errors.New("url 不允许指向本机地址")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := lookupHost(ctx, lower)
	if err != nil {
		return nil // unresolvable now; enforced at dial time
	}
	for _, a := range addrs {
		if cerr := p.CheckAddr(a); cerr != nil {
			return fmt.Errorf("url 主机 %s 解析到的地址 %s 不被允许: %w", host, a.Unmap().WithZone(""), cerr)
		}
	}
	return nil
}
