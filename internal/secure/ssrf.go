package secure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// lookupHost resolves a host name; replaceable in tests.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var (
	cgnat         = netip.MustParsePrefix("100.64.0.0/10")
	aliyunMeta    = netip.MustParseAddr("100.100.100.200")
	nat64         = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
	v4Broadcast   = netip.MustParseAddr("255.255.255.255")
	thisNetwork   = netip.MustParsePrefix("0.0.0.0/8")
	errNotAllowed = errors.New("目标地址不被允许")
)

// SafeUpstreamURL validates an admin-supplied api_base against SSRF.
//
// Always enforced: scheme http/https only, a non-empty host, no userinfo; hosts that are (or resolve
// to) link-local addresses (incl. the 169.254.169.254 / 100.100.100.200 cloud metadata endpoints),
// unspecified, multicast or broadcast addresses are rejected.
//
// When allowPrivate is false, loopback ("localhost" included), RFC1918, CGNAT (100.64/10) and IPv6
// unique-local addresses are rejected as well. When allowPrivate is true those are accepted, which is
// what private deployments with in-cluster model servers need.
//
// Host names are resolved (2s budget) and every returned address is checked. A name that cannot be
// resolved right now is not an error here (the admin plane may lack DNS for it); use DialControl on
// the outbound dialer to enforce the same policy at connect time, which also closes the DNS-rebinding
// window that any validate-then-connect check has.
func SafeUpstreamURL(raw string, allowPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("api_base 不是合法的 URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("api_base 仅支持 http 或 https 协议")
	}
	if u.User != nil {
		return errors.New("api_base 不允许包含用户名或密码")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("api_base 缺少主机名")
	}
	if p := u.Port(); p != "" {
		if n, err := parsePort(p); err != nil || n == 0 {
			return errors.New("api_base 端口无效")
		}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if err := checkUpstreamAddr(a, allowPrivate); err != nil {
			return fmt.Errorf("api_base 指向的地址 %s 不被允许：%w", a.Unmap().WithZone(""), err)
		}
		return nil
	}
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		if !allowPrivate {
			return errors.New("api_base 不允许指向本机地址")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := lookupHost(ctx, lower)
	if err != nil {
		return nil // unresolvable now; enforced again at dial time by DialControl
	}
	for _, a := range addrs {
		if err := checkUpstreamAddr(a, allowPrivate); err != nil {
			return fmt.Errorf("api_base 主机 %s 解析到的地址 %s 不被允许：%w", host, a.Unmap().WithZone(""), err)
		}
	}
	return nil
}

func parsePort(p string) (int, error) {
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return 0, errNotAllowed
		}
		if n = n*10 + int(p[i]-'0'); n > 65535 {
			return 0, errNotAllowed
		}
	}
	return n, nil
}

// checkUpstreamAddr applies the address policy documented on SafeUpstreamURL.
func checkUpstreamAddr(a netip.Addr, allowPrivate bool) error {
	a = a.Unmap().WithZone("")
	// Addresses that embed an IPv4 address are judged by the embedded address too.
	if a.Is6() {
		b := a.As16()
		switch {
		case nat64.Contains(a):
			if err := checkUpstreamAddr(netip.AddrFrom4([4]byte(b[12:16])), allowPrivate); err != nil {
				return err
			}
		case sixToFour.Contains(a):
			if err := checkUpstreamAddr(netip.AddrFrom4([4]byte(b[2:6])), allowPrivate); err != nil {
				return err
			}
		}
	}
	switch {
	case a.IsUnspecified() || thisNetwork.Contains(a):
		return errors.New("未指定地址")
	case a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast():
		return errors.New("链路本地地址（含云厂商元数据服务）")
	case a == aliyunMeta:
		return errors.New("云厂商元数据服务地址")
	case a.IsMulticast() || a == v4Broadcast:
		return errors.New("组播或广播地址")
	}
	if allowPrivate {
		return nil
	}
	switch {
	case a.IsLoopback():
		return errors.New("本机回环地址")
	case a.IsPrivate() || cgnat.Contains(a):
		return errors.New("内网地址")
	}
	return nil
}

// DialControl returns a net.Dialer.Control hook enforcing the SafeUpstreamURL address policy on the
// address actually being connected to (after DNS resolution), defeating DNS rebinding.
func DialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("拒绝连接 %s：%w", address, errNotAllowed)
		}
		if err := checkUpstreamAddr(ap.Addr(), allowPrivate); err != nil {
			return fmt.Errorf("拒绝连接 %s：%w", address, err)
		}
		return nil
	}
}
