package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func prefixes(s ...string) []netip.Prefix {
	var p []netip.Prefix
	for _, x := range s {
		p = append(p, netip.MustParsePrefix(x))
	}
	return p
}

var refusedAddresses = []string{
	"127.0.0.1", "127.255.255.254", "::1",
	"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fc00::1", "fd12:3456::1",
	"169.254.0.1", "169.254.169.254", "fe80::1", "fec0::1",
	"224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1",
	"0.0.0.0", "0.1.2.3", "::", "255.255.255.255", "240.0.0.1",
	"100.64.0.1", "100.100.100.200", "168.63.129.16", "192.0.0.192", "198.18.0.1",
	"192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
	"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
	"::127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1",
	"2001::1", "2001:db8::1", "2002:7f00:1::1", "2002:a9fe:a9fe::", "3fff::1", "5f00::1",
	"fd00:ec2::254",
}

func TestDialerBlocksAddresses(t *testing.T) {
	for _, s := range refusedAddresses {
		if !blocked(netip.MustParseAddr(s), nil) {
			t.Errorf("%s is dialled with nothing sealed", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "140.82.112.5", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"} {
		if blocked(netip.MustParseAddr(s), nil) {
			t.Errorf("%s is a public address and is refused", s)
		}
	}
	if !blocked(netip.Addr{}, nil) || !blocked(netip.MustParseAddr("fe80::1%eth0"), prefixes("fe80::/10")) {
		t.Error("no address, or one with a zone, is dialled")
	}
}

func TestSealedRangesAllowOnlyWhatTheyName(t *testing.T) {
	for _, c := range []struct {
		addr    string
		sealed  string
		dialled bool
	}{
		{"10.1.2.3", "10.1.2.0/28", true},
		{"10.1.2.16", "10.1.2.0/28", false},
		{"127.0.0.1", "10.0.0.0/8", false},
		{"::ffff:10.1.2.3", "10.1.2.0/28", true},
		{"::1", "127.0.0.0/8", false},
		{"fd12::5", "fd12::/64", true},
		// A range that happens to hold a metadata address does not open it.
		{"169.254.169.254", "169.254.0.0/16", false},
		{"169.254.169.254", "128.0.0.0/1", false},
		{"fd00:ec2::254", "fc00::/7", false},
		{"fe80::a9fe:a9fe", "fe80::/10", false},
		{"fe80::a9fe:a9fe", "fe80::a9fe:a9fe/128", true},
		{"168.63.129.16", "128.0.0.0/1", false},
		{"169.254.169.254", "169.254.169.254/32", true},
		{"fd00:ec2::254", "fd00:ec2::254/128", true},
		// These are never a server.
		{"0.0.0.0", "0.0.0.0/8", false},
		{"0.0.0.0", "0.0.0.0/32", false},
		{"::", "::/128", false},
		{"224.0.0.1", "224.0.0.0/4", false},
		{"ff02::1", "ff00::/8", false},
		{"255.255.255.255", "255.255.255.255/32", false},
	} {
		got := !blocked(netip.MustParseAddr(c.addr), prefixes(c.sealed))
		if got != c.dialled {
			t.Errorf("%s with %s sealed: dialled %v", c.addr, c.sealed, got)
		}
	}
}

type attempts struct{ list []string }

func (a *attempts) dial(_ context.Context, _, address string) (net.Conn, error) {
	a.list = append(a.list, address)
	return nil, errors.New("no network in this test")
}

// A name is checked by what it resolves to, and only the checked address is
// dialled, so a second lookup cannot change it.
func TestNamesAreCheckedByTheirAddresses(t *testing.T) {
	for name, answer := range map[string][]string{
		"private":        {"10.0.0.1"},
		"loopback":       {"127.0.0.1"},
		"metadata":       {"169.254.169.254"},
		"mapped":         {"::ffff:127.0.0.1"},
		"public first":   {"1.1.1.1", "10.0.0.1"},
		"private first":  {"10.0.0.1", "1.1.1.1"},
		"nothing at all": {},
	} {
		c := New(Options{})
		made := &attempts{}
		c.dial = made.dial
		c.lookup = answers(answer...)
		_, err := c.connect(context.Background(), endpoint{host: "api.test", port: 443}, nil, nil)
		if len(made.list) != 0 || err == nil {
			t.Errorf("%s: dialled %v, error %v", name, made.list, err)
		}
		if len(answer) > 0 && !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheCheckedAddressIsTheOneDialled(t *testing.T) {
	c := New(Options{})
	made := &attempts{}
	c.dial = made.dial
	lookups := 0
	c.lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		if lookups > 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1")}, nil
	}
	_, err := c.connect(context.Background(), endpoint{host: "api.test", port: 8443}, nil, nil)
	want := []string{"1.1.1.1:8443", "[2606:4700::1]:8443"}
	if lookups != 1 || !errors.Is(err, ErrConnect) || len(made.list) != 2 || made.list[0] != want[0] || made.list[1] != want[1] {
		t.Errorf("%d lookups, dialled %v, %v", lookups, made.list, err)
	}
}

func TestOneSilentAddressDoesNotUseAllTheTime(t *testing.T) {
	c := New(Options{})
	c.lookup = answers("1.1.1.1", "8.8.8.8")
	made := &attempts{}
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if len(made.list) == 0 {
			made.list = append(made.list, address)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return made.dial(ctx, network, address)
	}
	c.connectTimeout = 400 * time.Millisecond
	c.connect(context.Background(), endpoint{host: "api.test", port: 443}, nil, nil)
	if len(made.list) != 2 {
		t.Fatalf("dialled %v", made.list)
	}
}

// The system's resolver goes through the same check.
func TestLocalhostIsRefused(t *testing.T) {
	_, err := New(Options{}).connect(context.Background(), endpoint{host: "localhost", port: 443}, nil, nil)
	if !errors.Is(err, ErrAddress) {
		t.Fatal(err)
	}
}

func answers(s ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		var a []netip.Addr
		for _, x := range s {
			a = append(a, netip.MustParseAddr(x))
		}
		return a, nil
	}
}
