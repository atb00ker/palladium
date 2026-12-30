// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// fakeHost stands in for Android: every flow belongs to the UID in uid.
type fakeHost struct {
	uid      atomic.Int32
	network  atomic.Value
	packages map[int][]string
}

func (h *fakeHost) Owner(proto uint8, local, remote netip.AddrPort) int { return int(h.uid.Load()) }
func (h *fakeHost) Packages(uid int) []string                           { return h.packages[uid] }
func (h *fakeHost) Network() Medium                                     { return h.network.Load().(Medium) }

// phone is the apps' side of the VPN: a network stack whose packets go into
// a fake TUN device that the firewall reads.
type phone struct {
	stack *stack.Stack
	link  *channel.Endpoint
	tun   *fakeTUN
}

type fakeTUN struct {
	toFirewall chan []byte
	link       *channel.Endpoint
	closed     chan struct{}
	once       sync.Once
}

func (t *fakeTUN) ReadPacket(buf []byte) (int, error) {
	select {
	case b := <-t.toFirewall:
		if len(buf) < len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, b), nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *fakeTUN) WritePacket(b []byte) error {
	data := append([]byte(nil), b...)
	proto := header.IPv4ProtocolNumber
	if data[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	t.link.InjectInbound(proto, pkt)
	pkt.DecRef()
	return nil
}

func (t *fakeTUN) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

var phoneAddr = netip.MustParseAddr("10.0.0.2")

func newPhone(t *testing.T) *phone {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(512, forwarderMTU, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(phoneAddr.As4()).WithPrefix(),
	}, stack.AddressProperties{})
	any4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFromBytes(make([]byte, 4)))
	s.SetRouteTable([]tcpip.Route{{Destination: any4, NIC: 1}})
	ft := &fakeTUN{toFirewall: make(chan []byte, 512), link: link, closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		s.Close()
		link.Close()
	})
	go func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			data := append([]byte(nil), view.AsSlice()...)
			view.Release()
			pkt.DecRef()
			select {
			case ft.toFirewall <- data:
			case <-ctx.Done():
				return
			}
		}
	}()
	return &phone{stack: s, link: link, tun: ft}
}

func (p *phone) dial(t *testing.T, dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}, ipv4.ProtocolNumber)
}

// echoServer answers on a temporary loopback socket.
func echoServer(t *testing.T) netip.AddrPort {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// dnsServer answers every A question with answer.
func dnsServer(t *testing.T, answer netip.Addr) netip.AddrPort {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			h, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			if err := errors.Join(
				b.StartQuestions(),
				b.Question(q),
				b.StartAnswers(),
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.AResource{A: answer.As4()}),
			); err != nil {
				t.Error(err)
				return
			}
			msg, err := b.Finish()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := c.WriteTo(msg, from); err != nil {
				return
			}
		}
	}()
	return netip.MustParseAddrPort(c.LocalAddr().String())
}

func resolve(t *testing.T, p *phone, server netip.AddrPort, name string) dnsmessage.Message {
	t.Helper()
	conn, err := gonet.DialUDP(p.stack, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(server.Addr().As4()), Port: server.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	if err := errors.Join(
		b.StartQuestions(),
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}),
	); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("DNS answer: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		t.Fatalf("parse DNS answer: %v", err)
	}
	return reply
}

func echoes(conn net.Conn) bool {
	defer func() { _ = conn.Close() }()
	return echoRoundTrip(conn)
}

func echoRoundTrip(conn net.Conn) bool {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return false
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		return false
	}
	buf := make([]byte, 4)
	_, err := io.ReadFull(conn, buf)
	return err == nil && string(buf) == "ping"
}

// dialedConn hides concrete socket APIs from the forwarder.
type dialedConn struct{ net.Conn }

// TestFirewallOnly exercises injected TCP and UDP dialing, app blocks and network rules.
func TestFirewallOnly(t *testing.T) {
	echo := echoServer(t)
	resolver := dnsServer(t, netip.MustParseAddr("198.51.100.7"))
	host := &fakeHost{packages: map[int][]string{
		10050: {"org.example.browser"},
		10051: {"org.example.blocked"},
		10052: {"org.example.limited"},
		10053: {"org.example.wifionly"},
	}}
	host.network.Store(WiFi)
	var tcpDials, udpDials atomic.Int32
	dns := netip.MustParseAddr("192.0.2.53")
	dialer := &net.Dialer{}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		target := echo
		switch network {
		case "tcp":
			tcpDials.Add(1)
			if dst.Port() != 443 {
				t.Errorf("unexpected TCP destination %s", dst)
			}
		case "udp":
			udpDials.Add(1)
			target = resolver
			if dst != netip.AddrPortFrom(dns, 53) {
				t.Errorf("unexpected UDP destination %s", dst)
			}
		default:
			return nil, errors.New("unexpected dial protocol")
		}
		conn, err := dialer.DialContext(ctx, network, target.String())
		if err != nil {
			return nil, err
		}
		return dialedConn{conn}, nil
	}
	fw, err := New(t.TempDir(), host, Options{DialContext: dial, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetRules([]byte(`{"apps":[
		{"app":"org.example.blocked","mode":"block"},
		{"app":"org.example.limited","mode":"limit","sites":["example.com","203.0.113.0/24"]},
		{"app":"org.example.wifionly","mode":"allow","networks":{"wifi":true,"mobile":false}}]}`)); err != nil {
		t.Fatal(err)
	}

	p := newPhone(t)
	dev := fw.Wrap(p.tun)
	defer func() { _ = dev.Close() }()

	internet := func(addr string) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr(addr), 443) }
	reach := func(uid int32, dst netip.AddrPort) bool {
		host.uid.Store(uid)
		conn, err := p.dial(t, dst)
		if err != nil {
			return false
		}
		return echoes(conn)
	}

	if !reach(10050, internet("198.51.100.1")) {
		t.Error("an app without a rule cannot reach the internet")
	}
	before := tcpDials.Load()
	if before == 0 {
		t.Error("the forwarder did not use the injected dialer")
	}
	if reach(10051, internet("198.51.100.1")) || tcpDials.Load() != before {
		t.Error("a blocked app caused a dial")
	}
	if !reach(1000, internet("198.51.100.1")) {
		t.Error("the system cannot reach the internet")
	}
	if !reach(10052, internet("203.0.113.9")) {
		t.Error("a limited app cannot reach a listed range")
	}
	if reach(10052, internet("198.51.100.7")) {
		t.Error("a limited app reached an address no listed name resolved to")
	}
	host.uid.Store(1051) // Android's resolver
	resolve(t, p, netip.AddrPortFrom(dns, 53), "www.example.com")
	if udpDials.Load() == 0 {
		t.Error("UDP did not use the injected dialer")
	}
	if reach(10052, internet("198.51.100.7")) {
		t.Error("a DNS answer granted access to an opaque connection")
	}
	host.uid.Store(10052)
	connection, err := p.dial(t, internet("198.51.100.7"))
	if err != nil || !echoHello(connection, testHello("www.example.com", false, true)) {
		t.Fatalf("a limited app cannot reach a listed visible domain: %v", err)
	}
	if !reach(10053, internet("198.51.100.1")) {
		t.Error("a Wi-Fi app cannot use Wi-Fi")
	}
	host.network.Store(Mobile)
	fw.Reset()
	if reach(10053, internet("198.51.100.2")) {
		t.Error("a Wi-Fi app used mobile data")
	}

	activity := fw.Activity()
	reasons := map[Reason]bool{}
	for _, e := range activity {
		reasons[e.Reason] = true
	}
	for _, want := range []Reason{ReasonApp, ReasonSites, ReasonNetwork} {
		if !reasons[want] {
			t.Errorf("Activity has no %s entry: %+v", want, activity)
		}
	}
	allowed := fw.ActivityView(ActivityFilter{Kind: ActivityAllowed, Search: "www.example.com"}).Entries
	if len(allowed) != 1 || allowed[0].Destination != netip.MustParseAddr("198.51.100.7") ||
		allowed[0].Network != WiFi || allowed[0].Domain != "www.example.com" {
		t.Errorf("Activity did not record the allowed domain, address, and network: %+v", allowed)
	}
}

func TestActivitySettingsOnlyResetCaptureChanges(t *testing.T) {
	server := echoServer(t)
	for _, test := range []struct {
		name        string
		settings    ActivitySettings
		blockedOnly bool
		blockWrite  bool
		wantError   bool
		wantReset   bool
	}{
		{name: "unchanged", settings: ActivitySettings{RetentionDays: 7, Allowed: true}},
		{name: "retention only", settings: ActivitySettings{RetentionDays: 3, Allowed: true}},
		{name: "retention only in blocked mode", settings: ActivitySettings{RetentionDays: 3, Allowed: false}, blockedOnly: true},
		{name: "invalid retention", settings: ActivitySettings{Allowed: false}, wantError: true},
		{name: "failed write", settings: ActivitySettings{RetentionDays: 7, Allowed: false}, blockWrite: true, wantError: true},
		{name: "disable allowed capture", settings: ActivitySettings{RetentionDays: 7, Allowed: false}, wantReset: true},
		{name: "enable allowed capture", settings: ActivitySettings{RetentionDays: 7, Allowed: true}, blockedOnly: true, wantReset: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := &fakeHost{packages: map[int][]string{10050: {"org.example.browser"}}}
			host.uid.Store(10050)
			host.network.Store(WiFi)
			dialer := &net.Dialer{}
			fw, err := New(t.TempDir(), host, Options{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, server.String())
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer fw.Close()
			if test.blockedOnly {
				if err := fw.SetActivitySettings(ActivitySettings{RetentionDays: 7, Allowed: false}); err != nil {
					t.Fatal(err)
				}
			}
			if test.blockWrite {
				if err := os.Mkdir(fw.activity.settingsPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			phone := newPhone(t)
			device := fw.Wrap(phone.tun)
			defer func() { _ = device.Close() }()
			conn, err := phone.dial(t, netip.MustParseAddrPort("198.51.100.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if !echoRoundTrip(conn) {
				t.Fatal("the TCP relay did not echo before saving settings")
			}

			wantSettings := test.settings
			if test.wantError {
				wantSettings = fw.ActivityView(ActivityFilter{}).Settings
			}
			if err := fw.SetActivitySettings(test.settings); (err != nil) != test.wantError {
				t.Fatalf("SetActivitySettings error = %v, want error %v", err, test.wantError)
			}
			if got := fw.ActivityView(ActivityFilter{}).Settings; got != wantSettings {
				t.Fatalf("settings = %+v, want %+v", got, wantSettings)
			}
			if !test.wantError {
				var saved ActivitySettings
				if err := readActivityFile(fw.activity.settingsPath(), &saved); err != nil {
					t.Fatal(err)
				}
				if saved != wantSettings {
					t.Fatalf("saved settings = %+v, want %+v", saved, wantSettings)
				}
			}
			if test.wantReset {
				if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				var reply [1]byte
				if _, err := conn.Read(reply[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("capture change left the relay open: read error %v", err)
				}
			} else if !echoRoundTrip(conn) {
				t.Fatal("saving settings interrupted the existing TCP relay")
			}
		})
	}
}

func TestCloseCancelsPendingDial(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan error, 1)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		canceled <- ctx.Err()
		return nil, ctx.Err()
	}
	host := &fakeHost{}
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{DialContext: dial, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	p := newPhone(t)
	dev := fw.Wrap(p.tun)
	defer func() { _ = dev.Close() }()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if conn, err := p.dial(t, netip.MustParseAddrPort("198.51.100.1:443")); err == nil {
			_ = conn.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not start")
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	fw.Close()
	select {
	case err := <-canceled:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("dial ended with %v, want cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial kept running after the firewall closed")
	}
	<-finished
}

func TestDirectDialProtectsSocket(t *testing.T) {
	echo := echoServer(t)
	resolver := dnsServer(t, netip.MustParseAddr("198.51.100.7"))
	for _, tc := range []struct {
		name           string
		protect        func(int) bool
		wantEcho       bool
		wantProtection int32
	}{
		{name: "protected", protect: func(int) bool { return true }, wantEcho: true, wantProtection: 2},
		{name: "protection refused", protect: func(int) bool { return false }, wantProtection: 1},
		{name: "protection missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := &fakeHost{}
			host.network.Store(WiFi)
			var protected atomic.Int32
			options := Options{Logf: t.Logf}
			if tc.protect != nil {
				options.Protect = func(fd int) bool {
					protected.Add(1)
					return tc.protect(fd)
				}
			}
			fw, err := New(t.TempDir(), host, options)
			if err != nil {
				t.Fatal(err)
			}
			defer fw.Close()
			p := newPhone(t)
			// These test-only stacks share the machine with the loopback fixture.
			allowLoopback := tcpip.AllowExternalLoopbackTrafficOption(true)
			for _, s := range []*stack.Stack{p.stack, fw.forwarder().stack} {
				if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &allowLoopback); err != nil {
					t.Fatal(err)
				}
			}
			dev := fw.Wrap(p.tun)
			defer func() { _ = dev.Close() }()
			conn, err := p.dial(t, echo)
			if got := err == nil && echoes(conn); got != tc.wantEcho {
				t.Errorf("echo = %v, want %v (dial error %v)", got, tc.wantEcho, err)
			}
			if tc.wantEcho {
				resolve(t, p, resolver, "www.example.com")
			}
			if got := protected.Load(); got != tc.wantProtection {
				t.Errorf("protected sockets = %d, want %d", got, tc.wantProtection)
			}
		})
	}
}

// TestCombined checks which flows go to Tailscale while it carries the
// tailnet and an exit node.
func TestCombined(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10050: {"org.example.app"}, 10060: {"org.example.skip"}, 10070: {"org.example.split"}}}
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetRules([]byte(`{"apps":[{"app":"org.example.app","mode":"block"},{"app":"org.example.skip","mode":"allow","skip_exit":true}]}`)); err != nil {
		t.Fatal(err)
	}
	routes := Routes{
		Connected: true,
		Tailscale: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("10.20.0.0/16")},
		LAN:       []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		Split:     []string{"org.example.split"},
	}
	fw.SetRoutes(routes)
	syn := func(uid int32, dst string) Action {
		host.uid.Store(uid)
		return fw.decide(packet{proto: protoTCP, src: phoneAddr, dst: netip.MustParseAddr(dst), sport: uint16(40000 + uid%1000), dport: 443})
	}
	cases := []struct {
		uid  int32
		dst  string
		want Action
	}{
		{10050, "100.64.0.5", ToTailscale}, // a blocked app keeps the tailnet
		{10050, "10.20.1.1", ToTailscale},  // and subnet routes
		{10050, "192.168.1.10", Forward},   // and the LAN
		{10050, "198.51.100.1", Drop},      // but not the internet
		{10060, "198.51.100.1", Forward},   // no exit node: the internet leaves directly
	}
	for _, c := range cases {
		if got := syn(c.uid, c.dst); got != c.want {
			t.Errorf("uid %d to %s: got %v, want %v", c.uid, c.dst, got, c.want)
		}
	}
	routes.Exit = true
	fw.SetRoutes(routes)
	exitCases := []struct {
		uid  int32
		dst  string
		want Action
	}{
		{10060, "198.51.100.1", Forward},    // Skip Exit Node
		{10070, "198.51.100.1", Forward},    // the inherited split tunnelling list skips it too
		{1000, "198.51.100.1", ToTailscale}, // everything else uses the exit node
		{10060, "100.64.0.5", ToTailscale},  // Skip Exit Node keeps the tailnet
		{1000, "192.168.1.10", ToTailscale}, // LAN without Local Network Access
	}
	for _, c := range exitCases {
		if got := syn(c.uid, c.dst); got != c.want {
			t.Errorf("exit node: uid %d to %s: got %v, want %v", c.uid, c.dst, got, c.want)
		}
	}
	routes.Bypass = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	fw.SetRoutes(routes)
	if got := syn(1000, "192.168.1.10"); got != Forward {
		t.Errorf("LAN with Local Network Access: got %v", got)
	}
}

func TestUnknownOwner(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10050: {"org.example.app"}, 10051: {"org.example.unmatched"}, 10052: {""}}}
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetRules([]byte(`{"apps":[{"app":"org.example.app","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	fw.SetRoutes(Routes{Connected: true, LAN: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}})
	now := time.Now()
	fw.now = func() time.Time { return now }
	for i, tc := range []struct {
		name string
		uid  int32
		dst  string
		port uint16
		want Action
	}{
		{"unknown UID", -1, "198.51.100.1", 443, Drop},
		{"missing packages", 10053, "198.51.100.1", 443, Drop},
		{"invalid package name", 10052, "198.51.100.1", 443, Drop},
		{"known system", 1000, "198.51.100.1", 443, Forward},
		{"known app without a rule", 10051, "198.51.100.1", 443, Forward},
		{"loopback", -1, "127.0.0.1", 443, Forward},
		{"private IPv4", -1, "10.20.1.1", 443, Forward},
		{"private IPv6", -1, "fd00::1", 443, Forward},
		{"local subnet", -1, "198.18.0.1", 443, Forward},
		{"DNS", -1, "198.51.100.1", 53, Forward},
		{"tailnet", -1, "100.64.0.1", 443, ToTailscale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host.uid.Store(tc.uid)
			p := packet{proto: protoUDP, src: phoneAddr, dst: netip.MustParseAddr(tc.dst), sport: 40000 + uint16(i), dport: tc.port}
			if got := fw.decide(p); got != tc.want {
				t.Errorf("action = %v, want %v", got, tc.want)
			}
		})
	}

	p := packet{proto: protoUDP, src: phoneAddr, dst: netip.MustParseAddr("198.51.100.1"), sport: 40000, dport: 443}
	host.uid.Store(10051)
	if got := fw.decide(p); got != Drop {
		t.Errorf("unresolved decision before retry = %v, want drop", got)
	}
	now = now.Add(ownerRetry)
	if got := fw.decide(p); got != Forward {
		t.Errorf("resolved UID after retry = %v, want forward", got)
	}

	p.sport++
	host.packages[10053] = []string{"org.example.recovered"}
	host.uid.Store(10053)
	if got := fw.decide(p); got != Forward {
		t.Errorf("resolved package after retry = %v, want forward", got)
	}
}

func TestUnresolvedOwnersWithRuleModes(t *testing.T) {
	host := &fakeHost{}
	host.uid.Store(-1)
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	p := packet{proto: protoTCP, src: phoneAddr, dst: netip.MustParseAddr("198.51.100.1"), sport: 40000, dport: 443}
	for _, tc := range []struct {
		rules string
		want  Action
	}{
		{`{"apps":[{"app":"org.example.app","mode":"allow","skip_exit":true}]}`, Forward},
		{`{"apps":[{"app":"org.example.app","mode":"allow","networks":{"wifi":true,"mobile":false}}]}`, Drop},
		{`{"apps":[{"app":"org.example.app","mode":"limit","sites":["example.com"]}]}`, Drop},
	} {
		if err := fw.SetRules([]byte(tc.rules)); err != nil {
			t.Fatal(err)
		}
		if got := fw.decide(p); got != tc.want {
			t.Errorf("action under %s = %v, want %v", tc.rules, got, tc.want)
		}
	}
	if err := fw.SetOn(false); err != nil {
		t.Fatal(err)
	}
	if got := fw.decide(p); got != Forward {
		t.Errorf("action while off = %v, want forward", got)
	}
}

func TestEncryptedDNSFollowsPolicy(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10050: {"org.example.app"}}}
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetRules([]byte(`{"apps":[{"app":"org.example.app","mode":"limit","sites":["example.com"]}]}`)); err != nil {
		t.Fatal(err)
	}
	p := packet{proto: protoTCP, src: phoneAddr, dst: netip.MustParseAddr("198.51.100.1"), sport: 40000, dport: 853}
	host.uid.Store(1051)
	if got := fw.decide(p); got != Forward {
		t.Errorf("system encrypted DNS = %v, want forward", got)
	}
	p.sport++
	host.uid.Store(10050)
	if got := fw.decide(p); got != Forward {
		t.Errorf("unlisted app destination must be held for an explicit decision, got %v", got)
	}
	site, _, ok := fw.forwardRoute(p.flow())
	if !ok || site == nil || fw.checkSite(p.flow(), site, "") != nil {
		t.Error("unlisted app destination with no observed name was allowed")
	}
}

func TestRulesPersist(t *testing.T) {
	dir := t.TempDir()
	host := &fakeHost{}
	fw, err := New(dir, host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if fw.Enabled() {
		t.Error("enabled without rules")
	}
	if err := fw.SetRules([]byte(`{"apps":[{"app":"a.b","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := fw.SetRules([]byte(`{"apps":[{"app":"a.b","mode":"limit"}]}`)); err == nil {
		t.Error("an invalid document was accepted")
	}
	fw.activity.record("a.b", netip.MustParseAddr("198.51.100.1"), "", ReasonApp, time.Now())
	fw.Close()
	again, err := New(dir, host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.Enabled() || string(again.Rules()) != `{"apps":[{"app":"a.b","mode":"block"}]}` {
		t.Errorf("rules after a restart: %s", again.Rules())
	}
	if len(again.Activity()) != 1 {
		t.Errorf("activity after a restart: %+v", again.Activity())
	}
}

func TestTurnedOff(t *testing.T) {
	dir := t.TempDir()
	load := func() *Firewall {
		f, err := New(dir, &fakeHost{}, Options{Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(f.Close)
		return f
	}
	f := load()
	if s := f.Status(); !s.On || s.Enabled {
		t.Fatalf("without rules: %+v", s)
	}
	if err := f.SetRules([]byte(`{"apps":[{"app":"org.example.app","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := f.SetOn(false); err != nil {
		t.Fatal(err)
	}
	f = load()
	if s := f.Status(); s.On || s.Enabled || s.Apps != 1 {
		t.Fatalf("off, after a restart: %+v", s)
	}
	for range 2 {
		if err := f.SetOn(true); err != nil {
			t.Fatal(err)
		}
	}
	if s := load().Status(); !s.On || !s.Enabled {
		t.Fatalf("on again, after a restart: %+v", s)
	}
}

// A destination the network cannot reach, as IPv6 on one that has none, is
// refused at once, so the app does not wait before it tries another address.
func TestUnreachableUDPIsRefused(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{}}
	host.network.Store(WiFi)
	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("destination unreachable")
	}
	fw, err := New(t.TempDir(), host, Options{DialContext: dial, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	p := newPhone(t)
	dev := fw.Wrap(p.tun)
	defer func() { _ = dev.Close() }()

	host.uid.Store(10050)
	remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 1}), Port: 443}
	conn, err := gonet.DialUDP(p.stack, nil, &remote, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	refused := p.stack.Stats().ICMP.V4.PacketsReceived.DstUnreachable
	for end := time.Now().Add(2 * time.Second); refused.Value() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a send to an unreachable address was not refused")
		}
	}
}

func TestLocalNetworkSize(t *testing.T) {
	for prefix, local := range map[string]bool{
		"192.168.1.0/24": true, "10.0.0.0/8": true, "2001:db8:1::/64": true,
		"0.0.0.0/0": false, "128.0.0.0/1": false, "8.0.0.0/7": false, "2000::/3": false,
	} {
		if got := LocalNetwork(netip.MustParsePrefix(prefix)); got != local {
			t.Errorf("LocalNetwork(%s) = %v", prefix, got)
		}
	}
}

// changingHost changes the rules while the filter asks who owns a flow.
type changingHost struct {
	*fakeHost
	change func()
}

func (h *changingHost) Owner(proto uint8, local, remote netip.AddrPort) int {
	if h.change != nil {
		h.change()
		h.change = nil
	}
	return h.fakeHost.Owner(proto, local, remote)
}

func TestRuleChangeDuringDecision(t *testing.T) {
	host := &changingHost{fakeHost: &fakeHost{packages: map[int][]string{10050: {"org.example.app"}}}}
	host.network.Store(WiFi)
	host.uid.Store(10050)
	fw, err := New(t.TempDir(), host, Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	host.change = func() {
		if err := fw.SetRules([]byte(`{"apps":[{"app":"org.example.app","mode":"block"}]}`)); err != nil {
			t.Error(err)
		}
	}
	p := packet{proto: protoTCP, src: phoneAddr, dst: netip.MustParseAddr("203.0.113.1"), sport: 40000, dport: 443}
	if got := fw.decide(p); got != Drop {
		t.Errorf("a decision under replaced rules was applied: %v", got)
	}
	if got := fw.decide(p); got != Drop {
		t.Errorf("the next packet did not use the new block rule: %v", got)
	}
}
