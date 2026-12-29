// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Host is what the filter needs from Android.
type Host interface {
	// Owner returns the UID that owns a TCP or UDP connection
	// (ConnectivityManager.getConnectionOwnerUid), or -1.
	Owner(proto uint8, local, remote netip.AddrPort) int
	// Packages returns the package names of a UID.
	Packages(uid int) []string
	// Network returns the underlying network: WiFi, Mobile, or "" for any
	// other (Ethernet, none).
	Network() Medium
}

// Routes is what the filter needs to know about the VPN as it stands.
type Routes struct {
	// Connected is true while Tailscale carries the tailnet (combined mode)
	// and false in firewall-only mode.
	Connected bool
	// Tailscale holds Tailscale's routes except default routes: the tailnet
	// and the subnet routes accepted from peers.
	Tailscale []netip.Prefix
	// Exit is true while Tailscale routes the internet to an exit node.
	Exit bool
	// Bypass holds Tailscale's local routes (the LAN while an exit node
	// allows LAN access), which stay off the exit node.
	Bypass []netip.Prefix
	// LAN holds the directly connected subnets of the underlying network.
	LAN []netip.Prefix
	// SplitAllow and Split are the inherited split tunnelling list: while
	// the firewall is on, the apps it keeps off the VPN skip the exit node
	// instead. With SplitAllow the list names the apps that use the VPN.
	SplitAllow bool
	Split      []string
}

// Action is what happens to a packet an app sent.
type Action uint8

const (
	Drop Action = iota
	// ToTailscale passes the packet to Tailscale's own packet path.
	ToTailscale
	// Forward hands the packet to the forwarder, which sends the flow out on
	// the underlying network.
	Forward
)

// firstAppUID is Android's Process.FIRST_APPLICATION_UID; lower app IDs are
// the system, which the rules never match.
const firstAppUID = 10000

// flowIdle is how long a flow's decision is kept without packets.
const flowIdle = 5 * time.Minute

// ownerRetry limits rechecks while Android is still resolving the UID or
// its packages, such as while the VPN is starting.
const ownerRetry = time.Second

var (
	tailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// Firewall decides each flow apps send into the VPN.
type Firewall struct {
	dir  string
	host Host
	dial func(context.Context, string, string) (net.Conn, error)
	logf func(string, ...any)
	now  func() time.Time

	names    *names
	activity *Activity

	settingsMu sync.Mutex // Orders settings writes and their publication.
	mu         sync.Mutex
	off        bool
	// damaged is true while the saved rules could not be read.
	damaged bool
	// generation counts the changes that made the decisions stale, so that
	// one made before a change is not kept after it.
	generation uint64
	rules      Rules
	policy     *Policy
	routes     Routes
	split      map[string]bool
	flows      map[flow]decision
	frags      map[fragKey]decision
	apps       map[int]appInfo
	swept      time.Time
	fwd        *forwarder
	closeOnce  sync.Once
	stopSave   chan struct{}
	saveDone   chan struct{}
	closed     bool
}

type decision struct {
	action Action
	// uid owns the flow, or is -1.
	uid  int
	last time.Time
	// expires is set when the owner was unknown.
	expires time.Time
}

type appInfo struct {
	packages []string
	at       time.Time
}

const rulesFile = "firewall.json"
const activityFile = "firewall-activity.json"

// Beside the rules: a copy of the last document that was saved, and what was
// found where the rules could not be read.
const (
	goodFile   = "firewall.json.good"
	brokenFile = "firewall.json.broken"
)

// offFile exists while the member keeps the firewall off.
const offFile = "firewall-off"

// Options supplies the platform networking and diagnostic callbacks.
type Options struct {
	// DialContext opens a connected TCP or UDP socket for an allowed flow.
	// The address is a numeric IP and port. UDP connections must preserve
	// datagram boundaries and support deadlines. The dialer must honor
	// context cancellation during setup and arrange its own routing
	// outside the VPN packet device.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// Protect is Android's VpnService.protect. The default dialer uses it
	// before connecting each socket. Without either callback, dialing fails.
	Protect func(fd int) bool
	// Logf receives diagnostics. It defaults to discarding them.
	Logf func(string, ...any)
}

// New loads the rules and Activity saved in dir.
func New(dir string, host Host, options Options) (*Firewall, error) {
	if host == nil {
		return nil, errors.New("firewall requires a host")
	}
	if options.DialContext == nil {
		options.DialContext = directDialer(options.Protect).DialContext
	}
	if options.Logf == nil {
		options.Logf = func(string, ...any) {}
	}
	f := &Firewall{
		dir:      dir,
		host:     host,
		dial:     options.DialContext,
		logf:     options.Logf,
		now:      time.Now,
		flows:    make(map[flow]decision),
		frags:    make(map[fragKey]decision),
		apps:     make(map[int]appInfo),
		stopSave: make(chan struct{}),
		saveDone: make(chan struct{}),
	}
	f.names = newNames(f.listed)
	f.activity = loadActivity(filepath.Join(dir, activityFile), f.now())
	f.policy = &Policy{}
	f.load()
	if _, err := os.Stat(filepath.Join(dir, offFile)); err == nil {
		f.off = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	go f.saveLoop()
	return f, nil
}

// listed reports whether some rule lists a name.
func (f *Firewall) listed(name string) bool {
	f.mu.Lock()
	policy := f.policy
	f.mu.Unlock()
	for i := range policy.Apps {
		if policy.Apps[i].Lists(name) {
			return true
		}
	}
	return false
}

// load reads the saved rules. Where they cannot be read, the last good copy
// holds, or no rule at all, and the next document saved repairs them.
func (f *Firewall) load() {
	rules, policy, err := readRules(filepath.Join(f.dir, rulesFile))
	switch {
	case err == nil:
		f.rules, f.policy = rules, policy
		return
	case errors.Is(err, os.ErrNotExist):
		return
	}
	f.damaged = true
	f.logf("firewall: saved rules: %v", err)
	if data, err := os.ReadFile(filepath.Join(f.dir, rulesFile)); err == nil {
		if err := writeFile(filepath.Join(f.dir, brokenFile), data); err != nil {
			f.logf("firewall: keeping the damaged rules: %v", err)
		}
	}
	rules, policy, err = readRules(filepath.Join(f.dir, goodFile))
	if err != nil {
		f.logf("firewall: the copy of the rules: %v", err)
		return
	}
	f.rules, f.policy = rules, policy
}

func readRules(path string) (Rules, *Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Rules{}, nil, err
	}
	return androidRules(data)
}

// androidRules keeps the shared format available for validation without
// installing a mode until the Android transport can enforce it.
func androidRules(data []byte) (Rules, *Policy, error) {
	rules, policy, err := ParseRules(data)
	if err == nil && slices.ContainsFunc(rules.Apps, func(rule AppRule) bool { return rule.Mode == Except }) {
		return Rules{}, nil, errors.New("Everything Except These Sites requires Android site filtering support")
	}
	return rules, policy, err
}

// StopForwarding releases protected sockets and cached decisions after the
// host closes its wrapped packet device. The host may wrap a new device later.
func (f *Firewall) StopForwarding() {
	f.mu.Lock()
	fwd := f.fwd
	f.fwd = nil
	f.resetLocked()
	f.mu.Unlock()
	if fwd != nil {
		fwd.close()
	}
}

// Close saves Activity and stops the forwarder. Close wrapped devices first
// to finish any pending packet I/O.
func (f *Firewall) Close() {
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		f.StopForwarding()
		close(f.stopSave)
		<-f.saveDone
		if err := f.activity.save(f.now()); err != nil {
			f.logf("firewall: saving activity: %v", err)
		}
	})
}

func (f *Firewall) saveLoop() {
	defer close(f.saveDone)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-f.stopSave:
			return
		case <-ticker.C:
			if err := f.activity.save(f.now()); err != nil {
				f.logf("firewall: saving activity: %v", err)
			}
		}
	}
}

// Enabled reports whether the firewall has something to enforce: the member
// did not turn it off and some app has a rule.
func (f *Firewall) Enabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabledLocked()
}

func (f *Firewall) enabledLocked() bool {
	return !f.off && len(f.policy.Apps) > 0
}

// SetOn saves the member's switch. Off keeps the rules and enforces none.
func (f *Firewall) SetOn(on bool) error {
	f.settingsMu.Lock()
	defer f.settingsMu.Unlock()

	path := filepath.Join(f.dir, offFile)
	if on {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.MkdirAll(f.dir, 0o700); err != nil {
			return err
		}
		if err := writeFile(path, nil); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.off == on {
		change := FirewallOff
		if on {
			change = FirewallOn
		}
		f.RecordActivityChange(change)
	}
	f.off = !on
	f.resetLocked()
	return nil
}

// Rules returns the rule document.
func (f *Firewall) Rules() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	rules := f.rules
	if rules.Apps == nil {
		rules.Apps = []AppRule{}
	}
	data, _ := json.Marshal(rules)
	return data
}

// SetRules validates a rule document, saves it, and applies it to new and
// open flows. On an error the rules in force stay.
func (f *Firewall) SetRules(data []byte) error {
	rules, policy, err := androidRules(data)
	if err != nil {
		return err
	}
	if rules.Apps == nil {
		rules.Apps = []AppRule{}
	}
	saved, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	f.settingsMu.Lock()
	defer f.settingsMu.Unlock()

	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(f.dir, rulesFile), saved); err != nil {
		return err
	}
	// The rules are saved; a copy that cannot be written does not undo that.
	if err := writeFile(filepath.Join(f.dir, goodFile), saved); err != nil {
		f.logf("firewall: copying the rules: %v", err)
	}
	f.mu.Lock()
	f.damaged = false
	f.rules, f.policy = rules, policy
	f.resetLocked()
	f.RecordActivityChange(RulesChanged)
	f.mu.Unlock()
	return nil
}

// SetRoutes updates what the filter knows about the VPN.
func (f *Firewall) SetRoutes(r Routes) {
	r.Tailscale = slices.Clone(r.Tailscale)
	r.Bypass = slices.Clone(r.Bypass)
	r.LAN = slices.Clone(r.LAN)
	r.Split = slices.Clone(r.Split)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes = r
	f.split = make(map[string]bool, len(r.Split))
	for _, p := range r.Split {
		f.split[p] = true
	}
	f.resetLocked()
}

// Reset forgets every flow decision, for example after the underlying
// network changed, so the next packet of each flow is decided again.
func (f *Firewall) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resetLocked()
}

func (f *Firewall) resetLocked() {
	f.generation++
	clear(f.flows)
	clear(f.frags)
	clear(f.apps)
}

// Activity returns blocked attempts, most recent first.
func (f *Firewall) Activity() []Entry {
	return f.activity.List(f.now())
}

// ActivityView returns the local history and settings for the selected filter.
func (f *Firewall) ActivityView(filter ActivityFilter) ActivityView {
	return f.activity.view(filter, f.now())
}

// ActivityRevision lets a polling host skip rebuilding an unchanged history.
func (f *Firewall) ActivityRevision() int64 {
	f.activity.mu.Lock()
	defer f.activity.mu.Unlock()
	return f.activity.revision
}

// RecordsAllowed reports whether to capture per-app allowed connections.
func (f *Firewall) RecordsAllowed() bool { return f.activity.recordsAllowed() }

// SetActivitySettings persists an updated retention and capture policy.
func (f *Firewall) SetActivitySettings(settings ActivitySettings) error {
	if err := f.activity.setSettings(settings, f.now()); err != nil {
		return err
	}
	f.Reset()
	return nil
}

// ClearActivity removes saved history and its damaged copy, keeping settings.
func (f *Firewall) ClearActivity() error { return f.activity.clear() }

// RecordActivityChange records an actual VPN or underlying network transition.
func (f *Firewall) RecordActivityChange(change ActivityChange) {
	f.activity.add(Entry{Kind: ActivityChanged, Change: change}, f.now())
}

// RecordActivityNetwork adds the newly selected physical connection type.
func (f *Firewall) RecordActivityNetwork(network Medium) {
	f.activity.add(Entry{Kind: ActivityChanged, Change: NetworkChanged, Network: network}, f.now())
}

// FlushActivity commits the latest batch before a clean host shutdown.
func (f *Firewall) FlushActivity() error { return f.activity.save(f.now()) }

// Wrap starts reading from dev and takes ownership of it. The returned
// device receives and sends packets on the secondary VPN route. In
// firewall-only mode the returned device only needs to be closed.
func (f *Firewall) Wrap(dev PacketDevice) PacketDevice {
	return newDevice(f, dev)
}

func (f *Firewall) forwarder() *forwarder {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	if f.fwd == nil {
		fwd, err := newForwarder(f.dial, f.uidOf)
		if err != nil {
			f.logf("firewall: forwarder: %v", err)
			return nil
		}
		f.fwd = fwd
	}
	return f.fwd
}

// decide is called for every packet an app sends into the VPN.
func (f *Firewall) decide(p packet) Action {
	now := f.now()
	f.mu.Lock()
	if now.Sub(f.swept) > time.Minute {
		f.sweepLocked(now)
	}
	if p.later {
		d, ok := f.frags[p.fragKey()]
		f.mu.Unlock()
		if ok && (d.expires.IsZero() || now.Before(d.expires)) {
			return d.action
		}
		return Drop
	}
	key := p.flow()
	if d, ok := f.flows[key]; ok && (d.expires.IsZero() || now.Before(d.expires)) {
		d.last = now
		f.flows[key] = d
		if p.fragged {
			f.frags[p.fragKey()] = d
		}
		f.mu.Unlock()
		return d.action
	}
	routes, policy, generation := f.routes, f.policy, f.generation
	if f.off {
		policy = &Policy{}
	}
	f.mu.Unlock()

	action, uid, owned, event := f.newFlow(p, routes, policy, now, generation)

	f.mu.Lock()
	// Discard this packet when the rules or routes changed during lookup.
	// The next packet of the flow is evaluated against the current state.
	if generation != f.generation {
		f.mu.Unlock()
		return Drop
	}
	if event.Kind != "" {
		f.activity.add(event, now)
	}
	d := decision{action: action, uid: uid, last: now}
	if !owned {
		d.expires = now.Add(ownerRetry)
	}
	if p.proto == protoTCP || p.proto == protoUDP {
		if len(f.flows) >= maxFlows {
			dropOne(f.flows)
		}
		f.flows[key] = d
	}
	if p.fragged {
		if len(f.frags) >= maxFlows {
			dropOne(f.frags)
		}
		f.frags[p.fragKey()] = d
	}
	f.mu.Unlock()
	return action
}

// maxFlows caps the decisions kept. Dropping one only means that its flow is
// decided again.
const maxFlows = 16384

func dropOne[K comparable](m map[K]decision) {
	for k := range m {
		delete(m, k)
		return
	}
}

// uidOf names the app behind a flow the forwarder carries, or -1.
func (f *Firewall) uidOf(key flow) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d, ok := f.flows[key]; ok {
		return d.uid
	}
	return -1
}

func (f *Firewall) sweepLocked(now time.Time) {
	f.swept = now
	for k, d := range f.flows {
		if now.Sub(d.last) > flowIdle {
			delete(f.flows, k)
		}
	}
	for k, d := range f.frags {
		if now.Sub(d.last) > time.Minute {
			delete(f.frags, k)
		}
	}
	for uid, info := range f.apps {
		if now.Sub(info.at) > flowIdle {
			delete(f.apps, uid)
		}
	}
}

// newFlow decides a flow. It also returns the UID that owns it, or -1, and
// reports whether Android named its owner.
func (f *Firewall) newFlow(p packet, routes Routes, policy *Policy, now time.Time, generation uint64) (Action, int, bool, Entry) {
	path := classify(p, routes)
	viaTailscale := routes.Connected && (path == Tailnet || inAny(routes.Tailscale, p.dst))
	if p.proto != protoTCP && p.proto != protoUDP {
		// Android names owners of TCP and UDP only; ICMP to the tailnet goes
		// to Tailscale, and the forwarder carries no ICMP.
		if viaTailscale {
			return ToTailscale, -1, true, Entry{}
		}
		return Drop, -1, true, Entry{}
	}

	packages, uid, owned := f.owner(p, now, generation)
	if path == Internet && !owned && policy.restrictive {
		return Drop, uid, false, Entry{}
	}
	rule := policy.findAny(packages)
	conn := Connection{Destination: p.dst, Path: path}
	if path == Internet {
		conn.Network = f.host.Network()
	}
	verdict := policy.verdictFor(rule, conn)
	var names []string
	if !verdict.Allow && rule != nil && rule.Mode == Limit && *verdict.Reason == ReasonSites {
		names = f.names.lookup(p.dst, now)
		for _, name := range names {
			conn.Domain = name
			if v := policy.verdictFor(rule, conn); v.Allow {
				verdict = v
				break
			}
		}
		if !verdict.Allow {
			conn.Domain = ""
		}
	}
	event := Entry{Destination: p.dst, Network: conn.Network, Domain: conn.Domain}
	if !verdict.Allow {
		event.Kind, event.App, event.Reason = ActivityBlocked, rule.App, *verdict.Reason
	} else if path == Internet && len(packages) != 0 && f.activity.recordsAllowed() {
		event.Kind, event.App = ActivityAllowed, slices.Min(packages)
		if rule != nil {
			event.App = rule.App
		}
	}
	if event.Kind != "" && event.Domain == "" {
		if names == nil {
			names = f.names.lookup(p.dst, now)
		}
		if len(names) == 1 {
			event.Domain = names[0]
		}
	}
	if !verdict.Allow {
		return Drop, uid, owned, event
	}
	skip := verdict.Exit == ExitSkip || (rule != nil && rule.SkipExit) || f.splitSkips(routes, packages)
	switch path {
	case Tailnet:
		if routes.Connected {
			return ToTailscale, uid, owned, event
		}
		return Drop, uid, owned, Entry{}
	case LAN:
		// Whether the LAN goes through the exit node stays Tailscale's
		// Local Network Access setting (the bypass routes).
		if routes.Connected && routes.Exit && !skip && !inAny(routes.Bypass, p.dst) &&
			!p.dst.IsLinkLocalUnicast() && !p.dst.IsMulticast() {
			return ToTailscale, uid, owned, event
		}
		return Forward, uid, owned, event
	case DNS:
		if viaTailscale || (routes.Connected && routes.Exit && !inAny(routes.Bypass, p.dst)) {
			return ToTailscale, uid, owned, event
		}
		return Forward, uid, owned, event
	}
	if routes.Connected && routes.Exit && !skip {
		return ToTailscale, uid, owned, event
	}
	return Forward, uid, owned, event
}

// owner returns the UID, any packages it owns, and whether Android resolved
// its identity. Only a confirmed system UID is resolved with no packages.
func (f *Firewall) owner(p packet, now time.Time, generation uint64) ([]string, int, bool) {
	uid := f.host.Owner(p.proto, netip.AddrPortFrom(p.src, p.sport), netip.AddrPortFrom(p.dst, p.dport))
	if uid < 0 {
		return nil, -1, false
	}
	if uid%100000 < firstAppUID {
		return nil, uid, true
	}
	f.mu.Lock()
	info, ok := f.apps[uid]
	f.mu.Unlock()
	if ok {
		return info.packages, uid, true
	}
	packages := slices.Clone(f.host.Packages(uid))
	if len(packages) == 0 {
		return nil, uid, false
	}
	for _, name := range packages {
		if !validApp(name) || name[0] == '/' {
			return nil, uid, false
		}
	}
	f.mu.Lock()
	if f.generation == generation {
		f.apps[uid] = appInfo{packages: packages, at: now}
	}
	f.mu.Unlock()
	return packages, uid, true
}

func (p *Policy) findAny(packages []string) *App {
	for _, pkg := range packages {
		if app := p.Find(pkg); app != nil {
			return app
		}
	}
	return nil
}

func (f *Firewall) splitSkips(routes Routes, packages []string) bool {
	if len(packages) == 0 || len(routes.Split) == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	listed := false
	for _, pkg := range packages {
		if f.split[pkg] {
			listed = true
		}
	}
	return listed != routes.SplitAllow
}

// classify says where a destination lies.
func classify(p packet, routes Routes) Path {
	dst := p.dst
	switch {
	case (p.proto == protoUDP || p.proto == protoTCP) && p.dport == 53:
		return DNS
	case tailnet4.Contains(dst), tailnet6.Contains(dst), inAny(routes.Tailscale, dst):
		return Tailnet
	case dst.IsPrivate(), dst.IsLinkLocalUnicast(), dst.IsMulticast(), dst.IsLoopback(), dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		inAny(routes.LAN, dst), inAny(routes.Bypass, dst):
		return LAN
	}
	return Internet
}

// LocalNetwork reports whether a prefix of the underlying interface is small
// enough to be a local network. A wider mask, such as the /1 a hostile network
// hands out, is a way to the internet.
func LocalNetwork(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() >= 8
	}
	return prefix.Bits() >= 48
}

func inAny(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Status is what the screens and the control path show.
type Status struct {
	// On is the member's switch, Enabled whether there is something to enforce.
	On        bool `json:"on"`
	Enabled   bool `json:"enabled"`
	Apps      int  `json:"apps"`
	Flows     int  `json:"flows"`
	Connected bool `json:"connected"`
	Exit      bool `json:"exit"`
	// Damaged is true while the saved rules could not be read.
	Damaged bool `json:"damaged,omitempty"`
}

// Status returns the current state.
func (f *Firewall) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return Status{
		On:        !f.off,
		Enabled:   f.enabledLocked(),
		Apps:      len(f.policy.Apps),
		Flows:     len(f.flows),
		Connected: f.routes.Connected,
		Exit:      f.routes.Exit,
		Damaged:   f.damaged,
	}
}

// snoop records DNS answers on their way to apps. Only the answer to a flow
// from this device counts: anyone on the tailnet can send a packet from port 53.
func (f *Firewall) snoop(b []byte) {
	if len(b) < 28 {
		return
	}
	p, ok := parse(b)
	if !ok || p.sport != 53 || p.later {
		return
	}
	f.mu.Lock()
	_, asked := f.flows[p.reply()]
	f.mu.Unlock()
	if asked {
		f.names.snoop(p, f.now())
	}
}
