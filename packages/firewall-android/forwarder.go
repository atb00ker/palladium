// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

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
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	forwarderNIC = 1
	forwarderMTU = 1280
	dialTimeout  = 10 * time.Second
	nameTimeout  = 3 * time.Second
	udpIdle      = 2 * time.Minute
	dnsIdle      = 20 * time.Second
	// tcpBuffer is the most a connection holds each way for a side that does
	// not read. The apps are on the device, so it need not be large.
	tcpBuffer = 128 << 10
	// A connection whose app no longer answers, as after the VPN was built
	// again with another address, is closed after about two minutes.
	tcpKeepaliveIdle     = time.Minute
	tcpKeepaliveInterval = 15 * time.Second
	tcpKeepaliveCount    = 4
)

// forwarder ends the flows the firewall lets through to the underlying
// network in a user space network stack and opens each again from a socket
// that bypasses the VPN. It carries internet traffic in firewall-only mode,
// for Skip Exit Node, and to the LAN.
type forwarder struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	dial   func(context.Context, string, string) (net.Conn, error)
	ctx    context.Context
	cancel context.CancelFunc
	outMu  sync.Mutex
	out    *device
	udp    *peers
	tcp    *peers
	// uid names the app behind a flow, or -1.
	uid       func(flow) int
	route     func(flow) (*sitePolicy, context.Context, bool)
	checkSite func(flow, *sitePolicy, string) dialContext
}

func directDialer(protect func(int) bool) *net.Dialer {
	return &net.Dialer{
		ControlContext: func(_ context.Context, _, _ string, c syscall.RawConn) error {
			if protect == nil {
				return errors.New("firewall: direct dialing requires socket protection")
			}
			var ok bool
			if err := c.Control(func(fd uintptr) { ok = protect(int(fd)) }); err != nil {
				return err
			}
			if !ok {
				return errors.New("VpnService.protect failed")
			}
			return nil
		},
	}
}

func newForwarder(
	dial dialContext, uid func(flow) int,
	route func(flow) (*sitePolicy, context.Context, bool),
	checkSite func(flow, *sitePolicy, string) dialContext,
) (*forwarder, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcpBuffer, Max: tcpBuffer}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &receive)
	send := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcpBuffer, Max: tcpBuffer}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &send)
	link := channel.New(512, forwarderMTU, "")
	if err := s.CreateNIC(forwarderNIC, link); err != nil {
		return nil, errors.New(err.String())
	}
	// Accept packets for any address: the stack stands in for every server
	// the apps reach.
	s.SetPromiscuousMode(forwarderNIC, true)
	s.SetSpoofing(forwarderNIC, true)
	any4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFromBytes(make([]byte, 4)))
	any6, _ := tcpip.NewSubnet(tcpip.AddrFrom16([16]byte{}), tcpip.MaskFromBytes(make([]byte, 16)))
	s.SetRouteTable([]tcpip.Route{{Destination: any4, NIC: forwarderNIC}, {Destination: any6, NIC: forwarderNIC}})

	ctx, cancel := context.WithCancel(context.Background())
	f := &forwarder{
		stack:     s,
		link:      link,
		dial:      dial,
		ctx:       ctx,
		cancel:    cancel,
		udp:       newPeers(maxUDPPerApp, maxUDP),
		tcp:       newPeers(maxTCPPerApp, maxTCP),
		uid:       uid,
		route:     route,
		checkSite: checkSite,
	}
	tcpForwarder := tcp.NewForwarder(s, tcpBuffer, 1024, f.acceptTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(s, f.acceptUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	go f.outLoop()
	return f, nil
}

func (f *forwarder) attach(d *device) {
	f.outMu.Lock()
	defer f.outMu.Unlock()
	f.out = d
}

func (f *forwarder) detach(d *device) {
	f.outMu.Lock()
	defer f.outMu.Unlock()
	if f.out == d {
		f.out = nil
	}
}

func (f *forwarder) close() {
	f.cancel()
	f.stack.Close()
	f.link.Close()
}

// inject hands a packet an app sent to the stack.
func (f *forwarder) inject(b []byte) {
	var proto tcpip.NetworkProtocolNumber
	switch b[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	f.link.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// outLoop writes what the stack sends back to the apps.
func (f *forwarder) outLoop() {
	for {
		pkt := f.link.ReadContext(f.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		b := append([]byte(nil), view.AsSlice()...)
		view.Release()
		pkt.DecRef()
		f.outMu.Lock()
		out := f.out
		f.outMu.Unlock()
		if out != nil {
			out.writeOne(b)
		}
	}
}

func addrPort(addr tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(addr.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

func (f *forwarder) acceptTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	key := flow{protoTCP, addrPort(id.RemoteAddress, id.RemotePort), dst}
	site, epoch, known := f.route(key)
	if !known || epoch.Err() != nil {
		r.Complete(true)
		return
	}
	// A connection over the limit is reset: closing an open one would break a
	// download or a call that works.
	place := f.tcp.add(f.uid(key), false, func() {})
	if place == nil {
		r.Complete(true)
		return
	}

	var server net.Conn
	if site == nil {
		ctx, cancel := context.WithTimeout(epoch, dialTimeout)
		var err error
		server, err = f.dial(ctx, "tcp", dst.String())
		cancel()
		if err != nil || epoch.Err() != nil {
			if server != nil {
				_ = server.Close()
			}
			f.tcp.remove(place)
			r.Complete(true)
			return
		}
	}
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		f.tcp.remove(place)
		r.Complete(true)
		if server != nil {
			_ = server.Close()
		}
		return
	}
	r.Complete(false)
	idle, interval := tcpip.KeepaliveIdleOption(tcpKeepaliveIdle), tcpip.KeepaliveIntervalOption(tcpKeepaliveInterval)
	ep.SetSockOpt(&idle)
	ep.SetSockOpt(&interval)
	ep.SetSockOptInt(tcpip.KeepaliveCountOption, tcpKeepaliveCount)
	ep.SocketOptions().SetKeepAlive(true)
	client := gonet.NewTCPConn(&wq, ep)
	go func() {
		defer f.tcp.remove(place)
		if site == nil {
			relayTCP(epoch, client, server, nil)
			return
		}
		f.relayNamedTCP(epoch, key, site, client)
	}()
}

// gVisor completes the app-side handshake locally. Nothing is dialed or sent
// through the raw tunnel until the visible name or unknown rule is evaluated.
func (f *forwarder) relayNamedTCP(epoch context.Context, key flow, site *sitePolicy, client *gonet.TCPConn) {
	defer client.Close()
	stop := context.AfterFunc(epoch, func() { _ = client.Close() })
	defer stop()
	if err := client.SetReadDeadline(time.Now().Add(nameTimeout)); err != nil {
		return
	}
	name, prefix := readHello(client)
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	dial := f.checkSite(key, site, name)
	if dial == nil || epoch.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(epoch, dialTimeout)
	server, err := dial(ctx, "tcp", key.dst.String())
	cancel()
	if err != nil || epoch.Err() != nil {
		if server != nil {
			_ = server.Close()
		}
		return
	}
	relayTCP(epoch, client, server, prefix)
}

func relayTCP(ctx context.Context, client *gonet.TCPConn, server net.Conn, prefix []byte) {
	closeBoth := func() {
		_ = client.Close()
		_ = server.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	defer closeBoth()
	if ctx.Err() != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(server, io.MultiReader(bytes.NewReader(prefix), client))
		if half, ok := server.(interface{ CloseWrite() error }); ok && err == nil && half.CloseWrite() == nil {
			return
		}
		// A connection without half-close support cannot signal EOF while
		// leaving the reply direction open.
		closeBoth()
	}()
	if _, err := io.Copy(client, server); err != nil || client.CloseWrite() != nil {
		closeBoth()
	}
	<-done
}

func (f *forwarder) acceptUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	key := flow{protoUDP, addrPort(id.RemoteAddress, id.RemotePort), dst}
	_, epoch, known := f.route(key)
	if !known || epoch.Err() != nil {
		return false
	}
	// Connecting a UDP socket sends nothing and returns at once. Where the
	// network cannot reach the destination, as with IPv6 on one that has none,
	// the stack answers the app with "port unreachable", so it tries another
	// address without waiting.
	ctx, cancel := context.WithTimeout(epoch, dialTimeout)
	defer cancel()
	server, err := f.dial(ctx, "udp", dst.String())
	if err != nil || epoch.Err() != nil {
		if server != nil {
			_ = server.Close()
		}
		return false
	}
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		_ = server.Close()
		return false
	}
	client := gonet.NewUDPConn(&wq, ep)
	stop := make(chan struct{})
	var once sync.Once
	shut := func() {
		once.Do(func() {
			close(stop)
			_ = client.Close()
			_ = server.Close()
		})
	}
	place := f.udp.add(f.uid(key), true, shut)
	idle := udpIdle
	if dst.Port() == 53 {
		idle = dnsIdle
	}
	go func() {
		defer f.udp.remove(place)
		defer shut()
		cancel := context.AfterFunc(f.ctx, shut)
		defer cancel()
		cancelEpoch := context.AfterFunc(epoch, shut)
		defer cancelEpoch()
		relayUDP(epoch, &wq, ep, client, server, idle, place.touch, stop, shut)
	}()
	return true
}

// datagrams lends forwarding buffers. Direct sockets only take a buffer
// while a datagram is available.
var datagrams = sync.Pool{New: func() any { return new([65535]byte) }}

// relayUDP copies datagrams until either relay finishes or the connections
// are closed. It calls used for each forwarded datagram.
func relayUDP(epoch context.Context, wq *waiter.Queue, ep tcpip.Endpoint, client, server net.Conn, idle time.Duration, used func(), stop <-chan struct{}, shut func()) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		entry, readable := waiter.NewChannelEntry(waiter.ReadableEvents)
		wq.EventRegister(&entry)
		defer wq.EventUnregister(&entry)
		timer := time.NewTimer(idle)
		defer timer.Stop()
		for {
			if ep.Readiness(waiter.ReadableEvents) == 0 {
				select {
				case <-readable:
					continue
				case <-timer.C:
					return
				case <-stop:
					return
				}
			}
			if err := client.SetReadDeadline(time.Now().Add(idle)); err != nil {
				return
			}
			buf := datagrams.Get().(*[65535]byte)
			n, err := client.Read(buf[:])
			if err == nil {
				err = epoch.Err()
			}
			if err == nil {
				err = writeDatagram(server, buf[:n], idle)
			}
			datagrams.Put(buf)
			if err != nil {
				return
			}
			used()
			timer.Reset(idle)
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			if err := server.SetReadDeadline(time.Now().Add(idle)); err != nil {
				return
			}
			buf, n, err := readDatagram(server)
			if err == nil {
				err = epoch.Err()
			}
			if err == nil {
				err = writeDatagram(client, buf[:n], idle)
			}
			if buf != nil {
				datagrams.Put(buf)
			}
			if err != nil {
				return
			}
			used()
		}
	}()
	<-done
	shut()
	<-done
}

func writeDatagram(conn net.Conn, buf []byte, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	_, err := conn.Write(buf)
	return err
}

func readDatagram(conn net.Conn) (*[65535]byte, int, error) {
	if conn, ok := conn.(*net.UDPConn); ok {
		raw, err := conn.SyscallConn()
		if err != nil {
			return nil, 0, err
		}
		var buf *[65535]byte
		var n int
		var readErr error
		err = raw.Read(func(fd uintptr) bool {
			buf = datagrams.Get().(*[65535]byte)
			n, readErr = syscall.Read(int(fd), buf[:])
			if errors.Is(readErr, syscall.EAGAIN) {
				datagrams.Put(buf)
				buf = nil
				return false
			}
			return true
		})
		if err == nil {
			err = readErr
		}
		return buf, n, err
	}
	buf := datagrams.Get().(*[65535]byte)
	n, err := conn.Read(buf[:])
	return buf, n, err
}
