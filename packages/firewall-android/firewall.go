// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	// LinkLocalInterface scopes IPv6 link-local sockets on the direct path.
	LinkLocalInterface string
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

const (
	firstAppUID = 10000 // Android's Process.FIRST_APPLICATION_UID
	dnsUID      = 1051  // AOSP AID_DNS is reserved for Android's resolver.
)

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
	dir                 string
	host                Host
	dial                dialContext
	exitDial            dialContext
	tailnetDial         dialContext
	destinationPolicyV2 bool
	logf                func(string, ...any)
	now                 func() time.Time

	activity *Activity

	settingsMu sync.Mutex // Orders settings writes and their publication.
	mu         sync.Mutex
	off        bool
	// damaged is true while the saved rules could not be read.
	damaged bool
	// generation counts the changes that made the decisions stale, so that
	// one made before a change is not kept after it.
	generation  uint64
	flowContext context.Context
	cancelFlows context.CancelFunc
	rules       PolicyDocument
	policy      *VersionedPolicy
	routes      Routes
	split       map[string]bool
	flows       map[flow]decision
	frags       map[fragKey]decision
	apps        map[int]appInfo
	swept       time.Time
	fwd         *forwarder
	closeOnce   sync.Once
	stopSave    chan struct{}
	saveDone    chan struct{}
	closed      bool
}

type decision struct {
	action Action
	// uid owns the flow, or is -1.
	uid  int
	last time.Time
	// expires is set when the owner was unknown.
	expires     time.Time
	site        *sitePolicy
	ctx         context.Context
	cancel      context.CancelFunc
	syn         bool
	synSequence uint32
}

type dialContext func(context.Context, string, string) (net.Conn, error)

const (
	reasonExitUnavailable    Reason = "exit_unavailable"
	reasonTailnetUnavailable Reason = "tailnet_unavailable"
)

type sitePolicy struct {
	rules      []*App
	connection Connection
	generation uint64
	action     Action
	path       Path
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
	legacyFile = "firewall.json.v1"
)

// offFile exists while the member keeps the firewall off.
const offFile = "firewall-off"

// Options supplies the platform networking and diagnostic callbacks.
type Options struct {
	// DestinationPolicyV2 enables confirmed version 2 documents. The host
	// must feed IPv4 and IPv6 workload routes, including local and VPN peers,
	// into Wrap and keep its own transport outside the packet device.
	DestinationPolicyV2 bool
	// DialContext opens a connected TCP or UDP socket for an allowed flow.
	// The address is a numeric IP and port. UDP connections must preserve
	// datagram boundaries and support deadlines. The dialer must honor
	// context cancellation during setup and arrange its own routing
	// outside the VPN packet device.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// Protect is Android's VpnService.protect. The default dialer uses it
	// before connecting each socket. Without either callback, dialing fails.
	Protect func(fd int) bool
	// ExitDialContext opens validated hostname-filtered TCP flows through the
	// configured exit node. If absent, those flows are denied rather than
	// sent directly or put into the raw tunnel before a decision.
	ExitDialContext func(context.Context, string, string) (net.Conn, error)
	// TailnetDialContext opens validated hostname-filtered TCP flows to
	// tailnet and subnet-route peers. It must use the secondary VPN, never
	// the physical network. Explicit address rules use the raw packet route.
	TailnetDialContext func(context.Context, string, string) (net.Conn, error)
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
		dir:                 dir,
		host:                host,
		dial:                options.DialContext,
		exitDial:            options.ExitDialContext,
		tailnetDial:         options.TailnetDialContext,
		destinationPolicyV2: options.DestinationPolicyV2,
		logf:                options.Logf,
		now:                 time.Now,
		flows:               make(map[flow]decision),
		frags:               make(map[fragKey]decision),
		apps:                make(map[int]appInfo),
		stopSave:            make(chan struct{}),
		saveDone:            make(chan struct{}),
	}
	f.flowContext, f.cancelFlows = context.WithCancel(context.Background())
	f.activity = loadActivity(filepath.Join(dir, activityFile), f.now())
	f.policy = &VersionedPolicy{version: PolicyV1, policy: &Policy{}}
	f.load()
	if err := f.checkVersion(f.policy.Version()); err != nil {
		f.cancelFlows()
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, offFile)); err == nil {
		f.off = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	go f.saveLoop()
	return f, nil
}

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

func readRules(path string) (PolicyDocument, *VersionedPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PolicyDocument{}, nil, err
	}
	return ParsePolicyDocument(data)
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
	return !f.off && len(f.policy.Policy().Apps) > 0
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
	return f.rulesLocked()
}

func (f *Firewall) rulesLocked() []byte {
	data, _ := json.Marshal(f.rules)
	return data
}

// LegacyRules returns the document that was active before switching to v2.
func (f *Firewall) LegacyRules() ([]byte, error) {
	rules, policy, err := readRules(filepath.Join(f.dir, legacyFile))
	if err != nil {
		return nil, err
	}
	if policy.Version() != PolicyV1 {
		return nil, errors.New("the saved original is not a version 1 policy")
	}
	return json.Marshal(rules)
}

// SetRules validates, saves and applies a document to new and open flows.
// Hosts enabling version 2 must preview and confirm before using SetRules.
func (f *Firewall) SetRules(data []byte) error {
	return f.setRules(nil, data)
}

// ConfirmRules applies the reviewed document only if the active policy
// still matches the one used for preview.
func (f *Firewall) ConfirmRules(previous, data []byte) error {
	return f.setRules(previous, data)
}

func (f *Firewall) checkVersion(version PolicyVersion) error {
	if version == PolicyV2 && !f.destinationPolicyV2 {
		return errors.New("this VPN host has not enabled version 2 destination coverage")
	}
	return nil
}

func (f *Firewall) setRules(previous, data []byte) error {
	rules, policy, err := ParsePolicyDocument(data)
	if err != nil {
		return err
	}
	if err := f.checkVersion(policy.Version()); err != nil {
		return err
	}
	saved, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	f.settingsMu.Lock()
	defer f.settingsMu.Unlock()

	f.mu.Lock()
	current := f.rulesLocked()
	currentVersion := f.policy.Version()
	f.mu.Unlock()
	if previous != nil && !bytes.Equal(previous, current) {
		return errors.New("the active rules changed; review the new preview")
	}
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	if currentVersion == PolicyV1 && policy.Version() == PolicyV2 {
		if err := writeFile(filepath.Join(f.dir, legacyFile), current); err != nil {
			return fmt.Errorf("save the version 1 rules: %w", err)
		}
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
	f.cancelFlows()
	f.flowContext, f.cancelFlows = context.WithCancel(context.Background())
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
	f.settingsMu.Lock()
	defer f.settingsMu.Unlock()

	wasAllowed := f.RecordsAllowed()
	if err := f.activity.setSettings(settings, f.now()); err != nil {
		return err
	}
	if wasAllowed != settings.Allowed {
		f.Reset()
	}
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
		fwd, err := newForwarder(f.dialOnNetwork, f.uidOf, f.forwardRoute, f.checkSite)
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
	action, _ := f.decidePacket(p)
	return action
}

func (f *Firewall) decidePacket(p packet) (Action, uint64) {
	now := f.now()
	key := p.flow()
	uid, lookup := -1, p.startsTCP()
	f.mu.Lock()
	if p.proto == protoUDP && !p.later && !f.off && f.policy.Version() == PolicyV2 {
		lookup = true
	}
	if lookup {
		generation := f.generation
		f.mu.Unlock()
		uid = f.host.Owner(p.proto, key.src, key.dst)
		f.mu.Lock()
		if generation != f.generation {
			f.mu.Unlock()
			return Drop, generation
		}
	}
	if now.Sub(f.swept) > time.Minute {
		f.sweepLocked(now)
	}
	if p.later {
		d, ok := f.frags[p.fragKey()]
		generation := f.generation
		f.mu.Unlock()
		if ok && (d.expires.IsZero() || now.Before(d.expires)) && (d.ctx == nil || d.ctx.Err() == nil) {
			return d.action, generation
		}
		return Drop, generation
	}
	if d, ok := f.flows[key]; ok {
		expired := !d.expires.IsZero() && !now.Before(d.expires)
		newTCP := p.startsTCP() && (!d.syn || d.synSequence != p.tcpSequence || d.uid != uid)
		if expired || newTCP || (lookup && p.proto == protoUDP && d.uid != uid) {
			f.dropFlowLocked(key, d)
		} else {
			d.last = now
			f.flows[key] = d
			if p.fragged {
				f.frags[p.fragKey()] = d
			}
			generation := f.generation
			f.mu.Unlock()
			return d.action, generation
		}
	}
	routes, policy, generation := f.routes, f.policy, f.generation
	if f.off {
		policy = &VersionedPolicy{version: PolicyV1, policy: &Policy{}}
	}
	f.mu.Unlock()

	action, uid, owned, event, site := f.newFlow(p, routes, policy, now, generation, uid, lookup)

	f.mu.Lock()
	// Discard this packet when the rules or routes changed during lookup.
	// The next packet of the flow is evaluated against the current state.
	if generation != f.generation {
		f.mu.Unlock()
		return Drop, generation
	}
	if event.Kind != "" {
		f.activity.add(event, now)
	}
	d := decision{action: action, uid: uid, last: now, site: site, syn: p.startsTCP(), synSequence: p.tcpSequence}
	if (p.proto == protoTCP || p.proto == protoUDP) && action == Forward {
		d.ctx, d.cancel = context.WithCancel(f.flowContext)
	}
	if !owned {
		d.expires = now.Add(ownerRetry)
	}
	if p.proto == protoTCP || p.proto == protoUDP {
		if old, exists := f.flows[key]; exists {
			f.dropFlowLocked(key, old)
		}
		if len(f.flows) >= maxFlows {
			for evicted, older := range f.flows {
				f.dropFlowLocked(evicted, older)
				break
			}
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
	return action, generation
}

func (f *Firewall) dropFlowLocked(key flow, decision decision) {
	if decision.cancel != nil {
		decision.cancel()
	}
	delete(f.flows, key)
}

func (f *Firewall) currentGeneration(generation uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.closed && f.generation == generation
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
			f.dropFlowLocked(k, d)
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
func (f *Firewall) newFlow(p packet, routes Routes, policy *VersionedPolicy, now time.Time, generation uint64, uid int, lookup bool) (Action, int, bool, Entry, *sitePolicy) {
	v2 := policy.Version() == PolicyV2
	path := classify(p, routes)
	viaTailscale := routes.Connected && (path == Tailnet || inAny(routes.Tailscale, p.dst))
	if p.proto != protoTCP && p.proto != protoUDP {
		// Android can identify TCP and UDP owners. Protected VPN transport
		// never traverses this device.
		if viaTailscale && !(v2 && policy.Policy().restrictive) {
			return ToTailscale, -1, true, Entry{}, nil
		}
		return Drop, -1, true, Entry{}, nil
	}

	if !lookup {
		key := p.flow()
		uid = f.host.Owner(p.proto, key.src, key.dst)
	}
	packages, owned := f.owner(uid, now, generation, v2, p)
	if (v2 || path == Internet) && !owned && policy.Policy().restrictive {
		return Drop, uid, false, Entry{}, nil
	}

	conn := Connection{Destination: p.dst, Path: path}
	if v2 {
		conn.Path = policyPath(path, p.dst)
	}
	var rules []*App
	if v2 {
		// Packages sharing a UID cannot be independently attributed. Enforce
		// each applicable rule so a permissive sibling cannot bypass a denial.
		rules = policy.Policy().findAll(packages)
	} else if rule := policy.Policy().findAny(packages); rule != nil {
		rules = []*App{rule}
	}
	tracksNetwork := v2 || path == Internet
	readNetworkEarly := tracksNetwork && (routes.Connected || !owned || len(rules) != 0)
	if readNetworkEarly {
		conn.Network = f.host.Network()
	}
	canInspect := p.proto == protoTCP && (path == Internet || (v2 && path != DNS))
	skip := f.splitSkips(routes, packages)
	var pending []*App
	for _, candidate := range rules {
		verdict := policy.VerdictFor(candidate, conn)
		skip = skip || verdict.Exit == ExitSkip || candidate.SkipExit
		needsName := verdict.DestinationMatch == DestinationUnresolved ||
			(!v2 && candidate.NeedsFlowName(p.dst) && (verdict.Reason == nil || *verdict.Reason != ReasonNetwork))
		if canInspect && needsName {
			pending = append(pending, candidate)
			continue
		}
		if !verdict.Allow {
			event := Entry{Kind: ActivityBlocked, App: candidate.App, Destination: p.dst, Network: conn.Network, Reason: *verdict.Reason}
			return Drop, uid, owned, event, nil
		}
	}
	action := routeFlow(p, routes, path, viaTailscale, skip)
	if action == Drop {
		return Drop, uid, owned, Entry{}, nil
	}
	if len(pending) > 0 {
		return Forward, uid, owned, Entry{}, &sitePolicy{rules: pending, connection: conn, generation: generation, action: action, path: path}
	}
	var event Entry
	if tracksNetwork && len(packages) != 0 && f.activity.recordsAllowed() {
		if !readNetworkEarly {
			conn.Network = f.host.Network()
		}
		event = Entry{Kind: ActivityAllowed, App: slices.Min(packages), Destination: p.dst, Network: conn.Network}
		if len(rules) != 0 {
			event.App = rules[0].App
		}
	}
	return action, uid, owned, event, nil
}

func routeFlow(p packet, routes Routes, path Path, viaTailscale, skip bool) Action {
	useExit := routes.Connected && routes.Exit && !skip
	switch path {
	case Tailnet:
		if routes.Connected {
			return ToTailscale
		}
		return Drop
	case LAN:
		// Whether the LAN goes through the exit node stays Tailscale's
		// Local Network Access setting (the bypass routes).
		if useExit && !inAny(routes.Bypass, p.dst) && !p.dst.IsLinkLocalUnicast() && !p.dst.IsMulticast() {
			return ToTailscale
		}
	case DNS:
		if viaTailscale || (routes.Connected && routes.Exit && !inAny(routes.Bypass, p.dst)) {
			return ToTailscale
		}
	default:
		if useExit {
			return ToTailscale
		}
	}
	return Forward
}

// owner resolves Android's package identity, with separate allowances for
// legacy system UIDs and the package-less platform resolver.
func (f *Firewall) owner(uid int, now time.Time, generation uint64, v2 bool, p packet) ([]string, bool) {
	if uid < 0 {
		return nil, false
	}
	if !v2 && uid%100000 < firstAppUID {
		return nil, true
	}
	f.mu.Lock()
	info, ok := f.apps[uid]
	f.mu.Unlock()
	if ok {
		return info.packages, true
	}
	packages := slices.Clone(f.host.Packages(uid))
	if len(packages) == 0 {
		return nil, v2 && uid == dnsUID && resolverTransport(p)
	}
	for _, name := range packages {
		if !validApp(name) || name[0] == '/' {
			return nil, false
		}
	}
	f.mu.Lock()
	if f.generation == generation {
		f.apps[uid] = appInfo{packages: packages, at: now}
	}
	f.mu.Unlock()
	return packages, true
}

// AOSP tags platform DNS, DNS over TLS and HTTP/3 DNS sockets with AID_DNS.
func resolverTransport(p packet) bool {
	return p.dport == 53 || (p.proto == protoTCP && p.dport == 853) ||
		(p.proto == protoUDP && p.dport == 443)
}

func (p *Policy) findAny(packages []string) *App {
	for _, pkg := range packages {
		if app := p.Find(pkg); app != nil {
			return app
		}
	}
	return nil
}

func (p *Policy) findAll(packages []string) []*App {
	var rules []*App
	for i := range p.Apps {
		if slices.Contains(packages, p.Apps[i].App) {
			rules = append(rules, &p.Apps[i])
		}
	}
	return rules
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
	if (p.proto == protoUDP || p.proto == protoTCP) && p.dport == 53 {
		return DNS
	}
	return classifyAddress(p.dst, routes)
}

func classifyAddress(dst netip.Addr, routes Routes) Path {
	switch {
	case tailnet4.Contains(dst), tailnet6.Contains(dst), inAny(routes.Tailscale, dst):
		return Tailnet
	case dst.IsPrivate(), dst.IsLinkLocalUnicast(), dst.IsMulticast(), dst.IsLoopback(), dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		inAny(routes.LAN, dst), inAny(routes.Bypass, dst):
		return LAN
	}
	return Internet
}

func policyPath(path Path, destination netip.Addr) Path {
	if path == LAN && (destination.IsLinkLocalUnicast() || destination.IsLinkLocalMulticast()) {
		return LinkLocal
	}
	return path
}

// DestinationPath reports the current address path for a policy preview.
func (f *Firewall) DestinationPath(destination netip.Addr) Path {
	f.mu.Lock()
	routes := f.routes
	f.mu.Unlock()
	return policyPath(classifyAddress(destination, routes), destination)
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
	On            bool          `json:"on"`
	Enabled       bool          `json:"enabled"`
	Apps          int           `json:"apps"`
	Flows         int           `json:"flows"`
	Connected     bool          `json:"connected"`
	Exit          bool          `json:"exit"`
	PolicyVersion PolicyVersion `json:"policy_version"`
	// Damaged is true while the saved rules could not be read.
	Damaged bool `json:"damaged,omitempty"`
}

// Status returns the current state.
func (f *Firewall) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return Status{
		On:            !f.off,
		Enabled:       f.enabledLocked(),
		Apps:          len(f.policy.Policy().Apps),
		Flows:         len(f.flows),
		Connected:     f.routes.Connected,
		Exit:          f.routes.Exit,
		PolicyVersion: f.policy.Version(),
		Damaged:       f.damaged,
	}
}

// forwardRoute returns the current forwarding decision and its lifetime.
func (f *Firewall) forwardRoute(key flow) (*sitePolicy, context.Context, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	current, ok := f.flows[key]
	return current.site, current.ctx, ok && current.action == Forward && current.ctx != nil
}

func (f *Firewall) checkSite(key flow, site *sitePolicy, name string) dialContext {
	f.mu.Lock()
	defer f.mu.Unlock()
	current, ok := f.flows[key]
	if !ok || current.site != site || site.generation != f.generation || f.closed || current.ctx.Err() != nil {
		return nil
	}
	connection := site.connection
	connection.Domain = name
	entry := Entry{App: site.rules[0].App, Destination: connection.Destination, Domain: name, Network: connection.Network}
	dial, reason := f.siteDial(site)
	for _, rule := range site.rules {
		verdict := f.policy.VerdictFor(rule, connection)
		if !verdict.Allow {
			entry.App, reason = rule.App, *verdict.Reason
			break
		}
	}
	if reason != "" {
		entry.Kind, entry.Reason = ActivityBlocked, reason
		f.activity.add(entry, f.now())
		current.action = Drop
		f.flows[key] = current
		return nil
	}
	if f.activity.recordsAllowed() {
		entry.Kind = ActivityAllowed
		f.activity.add(entry, f.now())
	}
	return dial
}

func (f *Firewall) siteDial(site *sitePolicy) (dialContext, Reason) {
	if site.action == Forward {
		return f.dialOnNetwork, ""
	}
	if site.path == Tailnet {
		if f.tailnetDial == nil {
			return nil, reasonTailnetUnavailable
		}
		return f.tailnetDial, ""
	}
	if f.exitDial == nil {
		return nil, reasonExitUnavailable
	}
	return f.exitDial, ""
}

func (f *Firewall) dialOnNetwork(ctx context.Context, network, address string) (net.Conn, error) {
	destination, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	ip := destination.Addr()
	if ip.Is6() && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		f.mu.Lock()
		scope := f.routes.LinkLocalInterface
		f.mu.Unlock()
		if scope != "" {
			address = netip.AddrPortFrom(ip.WithZone(scope), destination.Port()).String()
		}
	}
	return f.dial(ctx, network, address)
}
