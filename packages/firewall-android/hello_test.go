// SPDX-License-Identifier: MIT

package firewall

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func testHello(name string, opaque, split bool) []byte {
	hostname := append([]byte{0}, binary.BigEndian.AppendUint16(nil, uint16(len(name)))...)
	hostname = append(hostname, name...)
	names := append(binary.BigEndian.AppendUint16(nil, uint16(len(hostname))), hostname...)
	extensions := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(names)))
	extensions = append(extensions, names...)
	if opaque {
		extensions = append(extensions, 0xfe, 0x0d, 0, 1, 0)
	}
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	handshake := append(binary.BigEndian.AppendUint32(nil, 1<<24|uint32(len(body))), body...)
	record := func(data []byte) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(data))), data...)
	}
	if split {
		return append(record(handshake[:12]), record(handshake[12:])...)
	}
	return record(handshake)
}

func echoHello(client net.Conn, payload []byte) bool {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(payload[:7]); err != nil {
		return false
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := client.Write(payload[7:]); err != nil {
		return false
	}
	prefix := make([]byte, len(payload))
	_, err := io.ReadFull(client, prefix)
	return err == nil && bytes.Equal(payload, prefix)
}

func TestVisibleNameAtOneAddress(t *testing.T) {
	for _, throughExit := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "exit"}[throughExit], func(t *testing.T) {
			echo := echoServer(t)
			host := &fakeHost{packages: map[int][]string{10050: {"test.browser"}}}
			host.uid.Store(10050)
			host.network.Store(WiFi)
			var direct, exit atomic.Int32
			dialer := func(dials *atomic.Int32) dialContext {
				return func(ctx context.Context, network, address string) (net.Conn, error) {
					dials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, echo.String())
				}
			}
			fw, err := New(t.TempDir(), host, Options{DialContext: dialer(&direct), ExitDialContext: dialer(&exit)})
			if err != nil {
				t.Fatal(err)
			}
			defer fw.Close()
			fw.SetRoutes(Routes{Connected: throughExit, Exit: throughExit})
			p := newPhone(t)
			dev := fw.Wrap(p.tun)
			defer dev.Close()
			for _, mode := range []Mode{Limit, Except} {
				if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"` + string(mode) + `","sites":["site.example"]}]}`)); err != nil {
					t.Fatal(err)
				}
				for _, trial := range []struct {
					name   string
					opaque bool
					allow  bool
				}{
					{"site.example", false, mode == Limit},
					{"other.example", false, mode == Except},
					{"site.example", true, mode == Except},
				} {
					beforeDirect, beforeExit := direct.Load(), exit.Load()
					stream, err := p.dial(t, netip.MustParseAddrPort("198.51.100.77:443"))
					if err != nil {
						t.Fatalf("TLS classification never reached the app-side handshake: %v", err)
					}
					if got := echoHello(stream, testHello(trial.name, trial.opaque, true)); got != trial.allow {
						t.Errorf("%s for %+v: got relay=%v", mode, trial, got)
					}
					want := int32(0)
					if trial.allow {
						want = 1
					}
					if throughExit {
						if direct.Load() != beforeDirect || exit.Load()-beforeExit != want {
							t.Error("a flow used the wrong dialer or a refused flow reached the exit")
						}
					} else if exit.Load() != beforeExit || direct.Load()-beforeDirect != want {
						t.Error("a flow used the wrong dialer or a refused flow reached the internet")
					}
					if len(dev.(*device).toTailscale) != 0 {
						t.Fatal("raw packets entered the tunnel before the site decision")
					}
				}
			}
		})
	}
}

func TestPendingNameDoesNotEscapeExitOrRuleChange(t *testing.T) {
	for _, changeRules := range []bool{false, true} {
		t.Run(map[bool]string{false: "no exit dialer", true: "rule changed during hello"}[changeRules], func(t *testing.T) {
			host := &fakeHost{packages: map[int][]string{10050: {"test.browser"}}}
			host.uid.Store(10050)
			host.network.Store(WiFi)
			var dialed atomic.Int32
			dial := func(context.Context, string, string) (net.Conn, error) {
				dialed.Add(1)
				return nil, net.ErrClosed
			}
			fw, err := New(t.TempDir(), host, Options{DialContext: dial})
			if err != nil {
				t.Fatal(err)
			}
			defer fw.Close()
			if !changeRules {
				fw.SetRoutes(Routes{Connected: true, Exit: true})
			}
			if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"limit","sites":["site.example"]}]}`)); err != nil {
				t.Fatal(err)
			}
			p := newPhone(t)
			dev := fw.Wrap(p.tun)
			defer dev.Close()
			client, err := p.dial(t, netip.MustParseAddrPort("198.51.100.77:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			payload := testHello("site.example", false, true)
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.Write(payload[:8]); err != nil {
				t.Fatal(err)
			}
			if changeRules {
				if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"block"}]}`)); err != nil {
					t.Fatal(err)
				}
			}
			_, _ = client.Write(payload[8:])
			if _, err := client.Read(make([]byte, 1)); err == nil {
				t.Error("a pending connection was not stopped")
			}
			if dialed.Load() != 0 || len(dev.(*device).toTailscale) != 0 {
				t.Error("a pending connection reached an upstream path")
			}
		})
	}
}

func TestNewSYNChecksTheCurrentOwner(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10050: {"test.allowed"}, 10051: {"test.blocked"}}}
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	fw.SetRoutes(Routes{Connected: true, Exit: true})
	if err := fw.SetRules([]byte(`{"apps":[{"app":"test.blocked","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	syn := packet{proto: protoTCP, tcpFlags: 2, tcpSequence: 15, src: phoneAddr,
		dst: netip.MustParseAddr("198.51.100.77"), sport: 40000, dport: 443}
	host.uid.Store(10050)
	if got := fw.decide(syn); got != ToTailscale {
		t.Fatalf("first connection: %v", got)
	}
	if got := fw.decide(syn); got != ToTailscale {
		t.Fatalf("retransmission of the same SYN: %v", got)
	}
	host.uid.Store(10051)
	if got := fw.decide(syn); got != Drop {
		t.Fatalf("a new owner reused an old connection decision: %v", got)
	}
	host.uid.Store(10050)
	syn.tcpSequence++
	if got := fw.decide(syn); got != ToTailscale {
		t.Fatalf("fresh allowed handshake inherited a denial: %v", got)
	}
}

func TestNewSiteRuleClosesEstablishedDirectFlow(t *testing.T) {
	echo := echoServer(t)
	host := &fakeHost{packages: map[int][]string{10050: {"test.browser"}}}
	host.uid.Store(10050)
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, echo.String())
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	p := newPhone(t)
	dev := fw.Wrap(p.tun)
	defer dev.Close()
	client, err := p.dial(t, netip.MustParseAddrPort("198.51.100.77:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	var reply [6]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "before" {
		t.Fatalf("the original flow was never established: %q %v", reply, err)
	}
	if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"limit","sites":["site.example"]}]}`)); err != nil {
		t.Fatal(err)
	}
	_, _ = client.Write([]byte("after"))
	if n, _ := client.Read(reply[:]); n != 0 {
		t.Fatalf("the old relay forwarded bytes after the site rule changed: %q", reply[:n])
	}
}

func TestDialReturningAcrossRuleChangeSendsNoPrefix(t *testing.T) {
	for _, route := range []struct {
		name string
		exit bool
	}{
		{name: "direct"},
		{name: "exit", exit: true},
	} {
		t.Run(route.name, func(t *testing.T) {
			testDialReturningAcrossRuleChange(t, route.exit)
		})
	}
}

func testDialReturningAcrossRuleChange(t *testing.T, throughExit bool) {
	t.Helper()
	host := &fakeHost{packages: map[int][]string{10050: {"test.browser"}}}
	host.uid.Store(10050)
	host.network.Store(WiFi)
	started, proceed := make(chan struct{}), make(chan struct{})
	remote := make(chan net.Conn, 1)
	delayedDial := func(context.Context, string, string) (net.Conn, error) {
		close(started)
		<-proceed
		local, peer := net.Pipe()
		remote <- peer
		return local, nil
	}
	var otherDials atomic.Int32
	unexpectedDial := func(context.Context, string, string) (net.Conn, error) {
		otherDials.Add(1)
		return nil, net.ErrClosed
	}
	options := Options{DialContext: delayedDial, ExitDialContext: unexpectedDial}
	if throughExit {
		options.DialContext, options.ExitDialContext = unexpectedDial, delayedDial
	}
	fw, err := New(t.TempDir(), host, options)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	defer func() {
		select {
		case <-proceed:
		default:
			close(proceed)
		}
	}()
	fw.SetRoutes(Routes{Connected: throughExit, Exit: throughExit})
	if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"limit","sites":["site.example"]}]}`)); err != nil {
		t.Fatal(err)
	}
	p := newPhone(t)
	dev := fw.Wrap(p.tun)
	defer dev.Close()
	client, err := p.dial(t, netip.MustParseAddrPort("198.51.100.77:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(testHello("site.example", false, false)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("allowed name never reached the dialer")
	}
	err = fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"block"}]}`))
	close(proceed)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server := <-remote:
		defer server.Close()
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := server.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("the cancelled dial received a TLS prefix or remained open: %d %v", n, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the test dialer did not return")
	}
	if got := otherDials.Load(); got != 0 {
		t.Errorf("the flow tried another transport %d times", got)
	}
	if len(dev.(*device).toTailscale) != 0 {
		t.Error("the stale flow queued packets for the raw VPN route")
	}
}

func TestExitQueueDiscardsPacketsDecidedBeforeRuleChange(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10050: {"test.browser"}, 10051: {"test.other"}}}
	host.network.Store(WiFi)
	host.uid.Store(10050)
	fw, err := New(t.TempDir(), host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	fw.SetRoutes(Routes{Connected: true, Exit: true})
	d := &device{fw: fw, toTailscale: make(chan exitPacket, 2), closed: make(chan struct{})}
	raw := func(last byte) []byte {
		return []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, protoUDP, 0, 0,
			10, 0, 0, 2, 198, 51, 100, last, 0x9c, 0x40, 0x1f, 0x90, 0, 8, 0, 0}
	}
	d.handle(raw(7))
	if len(d.toTailscale) != 1 {
		t.Fatal("allowed packet did not enter the queue")
	}
	if err := fw.SetRules([]byte(`{"apps":[{"app":"test.browser","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	host.uid.Store(10051)
	d.handle(raw(8))
	if len(d.toTailscale) != 2 {
		t.Fatal("the new allowed packet did not enter the queue")
	}
	var received [28]byte
	n, err := d.ReadPacket(received[:])
	if n != 28 || err != nil || received != [28]byte(raw(8)) {
		t.Fatalf("expected only the packet from the new policy generation: %v %v", received, err)
	}
}
