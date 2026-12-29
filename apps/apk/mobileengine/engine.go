// Package mobileengine exposes the Android firewall to Kotlin via gomobile.
package mobileengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	firewall "github.com/atb00ker/palladium/packages/firewall-android"
	"golang.org/x/sys/unix"
)

const maxDocumentSize = 1 << 20
const backupVersion = 1

// Platform supplies the VPN's Android-specific operations.
type Platform interface {
	Owner(protocol int32, source string, sourcePort int32, destination string, destinationPort int32) int32
	Packages(uid int32) string
	Network() string
	Protect(fd int32) bool
	TunnelClosed()
}

type host struct{ platform Platform }

func (h host) Owner(protocol uint8, source, destination netip.AddrPort) int {
	return int(h.platform.Owner(int32(protocol), source.Addr().String(), int32(source.Port()), destination.Addr().String(), int32(destination.Port())))
}

func (h host) Packages(uid int) []string {
	var packages []string
	if err := json.Unmarshal([]byte(h.platform.Packages(int32(uid))), &packages); err != nil {
		return nil
	}
	return packages
}

func (h host) Network() firewall.Medium { return firewall.Medium(h.platform.Network()) }

// Engine holds rules and VPN packet processing for one Android process.
type Engine struct {
	fw       *firewall.Firewall
	platform Platform
	mu       sync.Mutex
	device   firewall.PacketDevice
	tunnel   *tunnel
}

// Open loads the app-local firewall data.
func Open(dir string, platform Platform) (*Engine, error) {
	if platform == nil {
		return nil, errors.New("Android platform callbacks are required")
	}
	fw, err := firewall.New(dir, host{platform}, firewall.Options{
		DestinationPolicyV2: true,
		Protect:             func(fd int) bool { return platform.Protect(int32(fd)) },
	})
	if err != nil {
		return nil, err
	}
	return &Engine{fw: fw, platform: platform}, nil
}

// Start wraps a nonblocking TUN descriptor owned by Android. The Go engine
// closes its own duplicate, while Android retains its original descriptor.
func (e *Engine) Start(fd int32, network, scope string) error {
	routes, err := parseRoutes(network, scope)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.device != nil {
		return errors.New("the firewall already has a VPN interface")
	}
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("duplicate VPN descriptor: %w", err)
	}
	if err := unix.SetNonblock(duplicate, true); err != nil {
		_ = unix.Close(duplicate)
		return fmt.Errorf("configure VPN descriptor: %w", err)
	}
	file := os.NewFile(uintptr(duplicate), "Palladium VPN")
	e.fw.SetRoutes(routes)
	e.tunnel = &tunnel{file: file, closed: e.platform.TunnelClosed}
	e.device = e.fw.Wrap(e.tunnel)
	return nil
}

// Stop detaches the VPN interface and releases forwarding connections.
func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.device == nil {
		return nil
	}
	e.tunnel.intentional.Store(true)
	err := e.device.Close()
	e.device = nil
	e.tunnel = nil
	e.fw.StopForwarding()
	return err
}

// SetNetwork refreshes the local networks after Android switches interfaces.
func (e *Engine) SetNetwork(network, scope string) error {
	routes, err := parseRoutes(network, scope)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.device != nil {
		e.fw.SetRoutes(routes)
	}
	return nil
}

func parseRoutes(network, scope string) (firewall.Routes, error) {
	routes := firewall.Routes{LinkLocalInterface: scope}
	for _, field := range strings.Fields(network) {
		prefix, err := netip.ParsePrefix(field)
		if err != nil {
			return firewall.Routes{}, fmt.Errorf("read local network: %w", err)
		}
		if firewall.LocalNetwork(prefix) {
			routes.LAN = append(routes.LAN, prefix.Masked())
		}
	}
	return routes, nil
}

// Rules returns the current rule document.
func (e *Engine) Rules() string { return string(e.fw.Rules()) }

// SetRules validates and persists a replacement for the rule document.
func (e *Engine) SetRules(document string) error {
	_, policy, err := parsePolicy(document)
	if err != nil {
		return err
	}
	previous := e.Rules()
	_, current, err := parsePolicy(previous)
	if err != nil {
		return err
	}
	if policy.Version() != current.Version() {
		return errors.New("review and confirm the destination coverage change")
	}
	return e.ConfirmRules(previous, document)
}

// ConfirmRules applies the exact policy reviewed against the current document.
func (e *Engine) ConfirmRules(previous, document string) error {
	if len(previous) > maxDocumentSize || len(document) > maxDocumentSize {
		return errors.New("the rule document exceeds 1 MiB")
	}
	return e.fw.ConfirmRules([]byte(previous), []byte(document))
}

// LegacyRules returns the saved original for a local rollback preview.
func (e *Engine) LegacyRules() (string, error) {
	data, err := e.fw.LegacyRules()
	return string(data), err
}

func parsePolicy(document string) (firewall.PolicyDocument, *firewall.VersionedPolicy, error) {
	if len(document) > maxDocumentSize {
		return firewall.PolicyDocument{}, nil, errors.New("the rule document exceeds 1 MiB")
	}
	return firewall.ParsePolicyDocument([]byte(document))
}

// Status returns the engine status as JSON.
func (e *Engine) Status() (string, error) { return serialize(e.fw.Status()) }

// Activity returns the private activity view for the requested filter.
func (e *Engine) Activity(kind, search string) (string, error) {
	return serialize(e.fw.ActivityView(firewall.ActivityFilter{Kind: firewall.ActivityKind(kind), Search: search}))
}

func (e *Engine) ActivityRevision() int64 { return e.fw.ActivityRevision() }

func (e *Engine) RecordsAllowed() bool { return e.fw.RecordsAllowed() }

func (e *Engine) SetActivitySettings(days int32, allowed bool) error {
	return e.fw.SetActivitySettings(firewall.ActivitySettings{RetentionDays: int(days), Allowed: allowed})
}

func (e *Engine) ClearActivity() error { return e.fw.ClearActivity() }

func (e *Engine) RecordVpn(up bool) error {
	change := firewall.VpnDown
	if up {
		change = firewall.VpnUp
	}
	e.fw.RecordActivityChange(change)
	return e.fw.FlushActivity()
}

func (e *Engine) RecordNetwork(network string) {
	e.fw.RecordActivityNetwork(firewall.Medium(network))
}

// ExportRules returns a versioned backup without Activity or service state.
func (e *Engine) ExportRules() (string, error) {
	return serialize(ruleBackup{Version: backupVersion, Rules: e.fw.Rules()})
}

// ImportRules accepts a rules backup using the active policy version.
func (e *Engine) ImportRules(document string) error {
	rules, err := e.ReadBackup(document)
	if err != nil {
		return err
	}
	return e.SetRules(rules)
}

// ReadBackup validates a backup without applying it.
func (e *Engine) ReadBackup(document string) (string, error) {
	if len(document) > maxDocumentSize {
		return "", errors.New("the rules backup exceeds 1 MiB")
	}
	var backup ruleBackup
	decoder := json.NewDecoder(strings.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&backup); err != nil {
		return "", fmt.Errorf("invalid rules backup: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return "", errors.New("the rules backup contains trailing data")
	}
	if backup.Version != backupVersion {
		return "", fmt.Errorf("unsupported rules backup version %d", backup.Version)
	}
	if backup.Rules == nil || string(backup.Rules) == "null" {
		return "", errors.New("the backup has no rule document")
	}
	if _, _, err := parsePolicy(string(backup.Rules)); err != nil {
		return "", err
	}
	return string(backup.Rules), nil
}

type ruleBackup struct {
	Version int             `json:"version"`
	Rules   json.RawMessage `json:"rules"`
}

func serialize(value any) (string, error) {
	data, err := json.Marshal(value)
	return string(data), err
}

type tunnel struct {
	file        *os.File
	closed      func()
	intentional atomic.Bool
}

func (t *tunnel) ReadPacket(buffer []byte) (int, error) { return t.file.Read(buffer) }

func (t *tunnel) WritePacket(packet []byte) error {
	n, err := t.file.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func (t *tunnel) Close() error {
	err := t.file.Close()
	if !t.intentional.Load() {
		t.closed()
	}
	return err
}
