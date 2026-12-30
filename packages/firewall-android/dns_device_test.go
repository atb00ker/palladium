// SPDX-License-Identifier: MIT

package firewall

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestVersion2AppDNSDoesNotAuthorizeItsAnswer(t *testing.T) {
	const app = "org.example.browser"
	const name = "site.example"
	resolver := netip.MustParseAddrPort("192.0.2.53:53")
	destination := netip.MustParseAddrPort("198.51.100.77:443")
	upstreamDNS := dnsServer(t, destination.Addr())
	upstreamTCP := echoServer(t)
	host := &fakeHost{packages: map[int][]string{10050: {app}}}
	host.uid.Store(10050)
	host.network.Store(WiFi)
	var tcpDials, udpDials atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		switch {
		case network == "tcp" && address == destination.String():
			tcpDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, upstreamTCP.String())
		case network == "udp" && address == resolver.String():
			udpDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, upstreamDNS.String())
		default:
			t.Errorf("unexpected upstream %s %s", network, address)
			return nil, fmt.Errorf("unexpected upstream %s %s", network, address)
		}
	}
	fw, err := New(t.TempDir(), host, Options{DestinationPolicyV2: true, DialContext: dial})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	rules := []byte(`{"version":2,"apps":[{"app":"org.example.browser","mode":"limit","sites":["site.example","192.0.2.53"]}]}`)
	if err := fw.SetRules(rules); err != nil {
		t.Fatal(err)
	}
	phone := newPhone(t)
	dev := fw.Wrap(phone.tun)
	defer dev.Close()

	reply := resolve(t, phone, resolver, name)
	question := dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	if !reply.Response || reply.ID != 7 || reply.Truncated || reply.RCode != dnsmessage.RCodeSuccess ||
		len(reply.Questions) != 1 || reply.Questions[0] != question || len(reply.Answers) != 1 {
		t.Fatalf("unexpected DNS response: %+v", reply)
	}
	answer := reply.Answers[0]
	address, ok := answer.Body.(*dnsmessage.AResource)
	if !ok || answer.Header.Name != question.Name || answer.Header.Class != question.Class ||
		netip.AddrFrom4(address.A) != destination.Addr() || udpDials.Load() != 1 {
		t.Fatalf("unexpected DNS answer %+v after %d upstream dials", answer, udpDials.Load())
	}

	for _, trial := range []struct {
		name    string
		payload []byte
		allowed bool
	}{
		{name: "unknown name", payload: testHello(name, true, true)},
		{name: "other name", payload: testHello("other.example", false, true)},
		{name: "listed name", payload: testHello(name, false, true), allowed: true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			conn, err := phone.dial(t, destination)
			if err != nil {
				t.Fatalf("app-side TCP handshake: %v", err)
			}
			if got := echoHello(conn, trial.payload); got != trial.allowed {
				t.Fatalf("echo = %v, want %v", got, trial.allowed)
			}
			var wantDials int32
			if trial.allowed {
				wantDials = 1
			}
			if got := tcpDials.Load(); got != wantDials {
				t.Fatalf("TCP dials = %d, want %d", got, wantDials)
			}
		})
	}
	if queued := len(dev.(*device).toTailscale); queued != 0 {
		t.Fatalf("unexpected raw VPN packets: %d", queued)
	}
	entries := fw.ActivityView(ActivityFilter{Kind: ActivityAllowed, Search: resolver.Addr().String()}).Entries
	if len(entries) != 1 || entries[0].App != app || entries[0].Destination != resolver.Addr() || entries[0].Domain != "" {
		t.Fatalf("unexpected resolver Activity: %+v", entries)
	}
}
