package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

func ranges(s ...string) []netip.Prefix {
	p := make([]netip.Prefix, len(s))
	for i, x := range s {
		p[i] = netip.MustParsePrefix(x)
	}
	return p
}

var (
	// Never a server, whatever is sealed.
	neverRanges = ranges("0.0.0.0/8", "255.255.255.255/32", "::/128", "224.0.0.0/4", "ff00::/8")

	// Cloud metadata and host services, one of them on a public address. A
	// range that happens to hold one does not open it: it is sealed by itself.
	metadata = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.170.2"),
		netip.MustParseAddr("169.254.170.23"), netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("192.0.0.192"), netip.MustParseAddr("168.63.129.16"),
		netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd00:ec2::23"),
		netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("fe80::a9fe:a9fe"),
	}

	// IPv4 space that is not the public internet.
	specialV4 = ranges("10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4")

	// IPv6 is the other way round: only global unicast is public, less the
	// parts of it that are reserved or carry an IPv4 address inside.
	globalV6  = netip.MustParsePrefix("2000::/3")
	specialV6 = ranges("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

func in(a netip.Addr, list []netip.Prefix) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// blocked reports whether an address may not be dialled, given the private
// ranges sealed with the credential.
func blocked(a netip.Addr, sealed []netip.Prefix) bool {
	if !a.IsValid() || a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	switch {
	case in(a, neverRanges):
		return true
	case slices.Contains(metadata, a):
		return !slices.Contains(sealed, netip.PrefixFrom(a, a.BitLen()))
	case a.Is4() && !in(a, specialV4):
		return false
	case a.Is6() && globalV6.Contains(a) && !in(a, specialV6):
		return false
	}
	return !in(a, sealed)
}

// connect looks the host up once, refuses the answer if any address in it is
// blocked, and dials the addresses it checked. Nothing looks the name up again,
// so it cannot be changed between the check and the connection.
func (c *Client) connect(ctx context.Context, e endpoint, sealed []netip.Prefix, roots *x509.CertPool) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.connectTimeout)
	defer cancel()
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(e.host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = c.lookup(ctx, e.host); err != nil {
		return nil, fail(ErrConnect, "the name "+strconv.Quote(e.host)+" does not resolve")
	}
	if len(addrs) == 0 {
		return nil, fail(ErrConnect, "the name "+strconv.Quote(e.host)+" has no address")
	}
	for _, a := range addrs {
		if blocked(a, sealed) {
			return nil, fail(ErrAddress, a.Unmap().WithZone("").String()+" for "+strconv.Quote(e.host))
		}
	}
	var raw net.Conn
	// Each address has a share of the time, so that a silent one does not use
	// it all.
	share := c.connectTimeout / time.Duration(len(addrs))
	for _, a := range addrs {
		attempt, stop := context.WithTimeout(ctx, share)
		conn, err := c.dial(attempt, "tcp", netip.AddrPortFrom(a.Unmap(), e.port).String())
		stop()
		if err == nil {
			raw = conn
			break
		}
	}
	if raw == nil {
		return nil, fail(ErrConnect, "no connection to "+strconv.Quote(e.host))
	}
	conn := tls.Client(raw, &tls.Config{ServerName: e.host, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fail(ErrConnect, "TLS with "+strconv.Quote(e.host)+" failed")
	}
	return conn, nil
}
