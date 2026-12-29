// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"io"
	"os"
	"sync"
)

// MaxPacketSize is large enough for a complete IPv4 or non-jumbo IPv6 packet.
const MaxPacketSize = 65535 + 40

// PacketDevice transports raw IP packets, one per call, without a link header.
// A read buffer must have room for MaxPacketSize bytes. A write consumes the
// packet before it returns. Close must interrupt pending reads and writes.
type PacketDevice interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) error
	Close() error
}

// device sends outgoing packets to the selected path and writes replies to
// the app. A VPN that carries a secondary route reads and writes those packets
// through this wrapper.
type exitPacket struct {
	bytes      []byte
	generation uint64
}

type device struct {
	fw  *Firewall
	dev PacketDevice
	fwd *forwarder

	toTailscale chan exitPacket
	closed      chan struct{}
	closeOnce   sync.Once
	closeErr    error
	writeMu     sync.Mutex
}

func newDevice(fw *Firewall, dev PacketDevice) *device {
	d := &device{
		fw:          fw,
		dev:         dev,
		fwd:         fw.forwarder(),
		toTailscale: make(chan exitPacket, 256),
		closed:      make(chan struct{}),
	}
	if d.fwd != nil {
		d.fwd.attach(d)
	}
	go d.readLoop()
	return d
}

func (d *device) readLoop() {
	buf := make([]byte, MaxPacketSize)
	for {
		n, err := d.dev.ReadPacket(buf)
		if n > 0 && n <= len(buf) {
			d.handle(buf[:n])
		}
		if err != nil {
			select {
			case <-d.closed:
			default:
				d.fw.logf("firewall: TUN read: %v", err)
			}
			_ = d.Close()
			return
		}
	}
}

func (d *device) handle(b []byte) {
	p, ok := parse(b)
	if !ok {
		return
	}
	action, generation := d.fw.decidePacket(p)
	switch action {
	case ToTailscale:
		packet := append([]byte(nil), b...)
		select {
		case d.toTailscale <- exitPacket{bytes: packet, generation: generation}:
		case <-d.closed:
		}
	case Forward:
		if d.fwd != nil && d.fw.currentGeneration(generation) {
			d.fwd.inject(b)
		}
	}
}

func (d *device) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
	}
	for {
		select {
		case packet := <-d.toTailscale:
			if !d.fw.currentGeneration(packet.generation) {
				continue
			}
			if len(buf) < len(packet.bytes) {
				return 0, io.ErrShortBuffer
			}
			return copy(buf, packet.bytes), nil
		case <-d.closed:
			return 0, os.ErrClosed
		}
	}
}

func (d *device) WritePacket(b []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	select {
	case <-d.closed:
		return os.ErrClosed
	default:
	}
	return d.dev.WritePacket(b)
}

func (d *device) writeOne(b []byte) {
	if err := d.WritePacket(b); err != nil {
		select {
		case <-d.closed:
		default:
			d.fw.logf("firewall: TUN write: %v", err)
		}
	}
}

func (d *device) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		if d.fwd != nil {
			d.fwd.detach(d)
		}
		d.closeErr = d.dev.Close()
	})
	return d.closeErr
}
