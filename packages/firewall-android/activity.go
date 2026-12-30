// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	MaxEntries           = 1000 // Blocked attempts.
	MaxAge               = 7 * 24 * time.Hour
	maxAllowed           = 2000
	maxChanges           = 256
	maxActivityBytes     = 4 << 20
	maxActivityCount     = 1<<31 - 1
	activitySettingsFile = "firewall-activity-settings.json"
)

type ActivityKind string

const (
	ActivityAllowed ActivityKind = "allowed"
	ActivityBlocked ActivityKind = "blocked"
	ActivityChanged ActivityKind = "change"
)

type ActivityChange string

const (
	NetworkChanged ActivityChange = "network"
	VpnUp          ActivityChange = "vpn_up"
	VpnDown        ActivityChange = "vpn_down"
	RulesChanged   ActivityChange = "rules"
	FirewallOn     ActivityChange = "firewall_on"
	FirewallOff    ActivityChange = "firewall_off"
)

// Entry is one Activity entry. Times are Unix seconds.
type Entry struct {
	Kind        ActivityKind   `json:"kind"`
	App         string         `json:"app,omitempty"`
	Destination netip.Addr     `json:"destination,omitzero"`
	Domain      string         `json:"domain,omitempty"`
	Network     Medium         `json:"network,omitempty"`
	Reason      Reason         `json:"reason,omitempty"`
	Change      ActivityChange `json:"change,omitempty"`
	Count       uint64         `json:"count"`
	First       int64          `json:"first"`
	Last        int64          `json:"last"`
}

type ActivitySettings struct {
	RetentionDays int  `json:"retention_days"`
	Allowed       bool `json:"allowed"`
}

type ActivityFilter struct {
	Kind   ActivityKind
	Search string
}

type ActivityView struct {
	Entries   []Entry          `json:"entries"`
	Settings  ActivitySettings `json:"settings"`
	Recovered bool             `json:"recovered"`
	Revision  int64            `json:"revision"`
}

type activityKey struct {
	kind    ActivityKind
	app     string
	dst     netip.Addr
	domain  string
	network Medium
	reason  Reason
	change  ActivityChange
}

func (e Entry) key() activityKey {
	return activityKey{e.Kind, e.App, e.Destination, e.Domain, e.Network, e.Reason, e.Change}
}

var activityLimits = map[ActivityKind]int{
	ActivityBlocked: MaxEntries,
	ActivityAllowed: maxAllowed,
	ActivityChanged: maxChanges,
}

// Activity keeps a bounded log in the private firewall data directory. Changes
// to settings and Clear are durable before they return.
type Activity struct {
	ioMu       sync.Mutex
	mu         sync.Mutex
	path       string
	settings   ActivitySettings
	entries    map[activityKey]Entry
	counts     map[ActivityKind]int
	oldestLast int64 // Lower bound on retained Last timestamps after trimming.
	dirty      bool
	recovered  bool
	revision   int64
	damagedAt  time.Time
}

func loadActivity(path string, now time.Time) *Activity {
	a := &Activity{
		path:     path,
		settings: ActivitySettings{RetentionDays: 7, Allowed: true},
		entries:  make(map[activityKey]Entry),
		counts:   make(map[ActivityKind]int),
	}
	if path == "" {
		return a
	}
	_ = removeActivityTemps(path)
	var settings ActivitySettings
	err := readActivityFile(a.settingsPath(), &settings)
	switch {
	case err == nil && settings.valid():
		a.settings = settings
	case !errors.Is(err, os.ErrNotExist):
		// A damaged preference must never start recording allowed traffic.
		a.settings.Allowed = false
		a.recovered = true
	}
	var saved []Entry
	err = readActivityFile(path, &saved)
	if err == nil {
		for _, entry := range saved {
			if entry.Kind == "" {
				entry.Kind = ActivityBlocked // The previous release stored a blocked-only array.
			}
			if !entry.valid() {
				err = errors.New("invalid activity entry")
				break
			}
			a.recordLocked(entry)
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		clear(a.entries)
		clear(a.counts)
		a.recovered = true
		// Keep a single damaged copy until Clear or the retention deadline.
		_ = os.Rename(path, path+".broken")
		a.dirty = true
	}
	a.trimLocked(now)
	if info, err := os.Stat(path + ".broken"); err == nil {
		a.damagedAt = info.ModTime()
		a.recovered = true
		a.expireDamagedLocked(now)
	}
	return a
}

func removeActivityTemps(path string) error {
	files, err := os.ReadDir(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, file := range files {
		name := file.Name()
		if strings.HasPrefix(name, filepath.Base(path)+".") && name != filepath.Base(path)+".broken" {
			if err := os.Remove(filepath.Join(filepath.Dir(path), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (a *Activity) expireDamagedLocked(now time.Time) {
	if !a.damagedAt.IsZero() && a.damagedAt.Before(now.Add(-a.retention())) {
		if err := os.Remove(a.path + ".broken"); err == nil || errors.Is(err, os.ErrNotExist) {
			a.damagedAt = time.Time{}
		}
	}
}

func (s ActivitySettings) valid() bool { return 1 <= s.RetentionDays && s.RetentionDays <= 30 }

func (e Entry) valid() bool {
	if e.Count == 0 || e.First < 0 || e.Last < e.First || len(e.App) > 256 || len(e.Domain) > 253 {
		return false
	}
	switch e.Kind {
	case ActivityChanged:
		switch e.Change {
		case NetworkChanged, VpnUp, VpnDown, RulesChanged, FirewallOn, FirewallOff:
			return e.App == "" && !e.Destination.IsValid() && e.Domain == "" && e.Reason == ""
		}
	case ActivityAllowed, ActivityBlocked:
		return e.App != "" && e.Destination.IsValid() && e.Change == "" &&
			((e.Kind == ActivityBlocked && e.Reason != "") || (e.Kind == ActivityAllowed && e.Reason == ""))
	}
	return false
}

func readActivityFile(path string, dest any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxActivityBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxActivityBytes {
		return errors.New("activity file exceeds its size limit")
	}
	return json.Unmarshal(data, dest)
}

func (a *Activity) settingsPath() string {
	return filepath.Join(filepath.Dir(a.path), activitySettingsFile)
}

func (a *Activity) retention() time.Duration {
	return time.Duration(a.settings.RetentionDays) * 24 * time.Hour
}

func (a *Activity) recordsAllowed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.Allowed
}

func (a *Activity) record(app string, dst netip.Addr, domain string, reason Reason, now time.Time) {
	a.add(Entry{Kind: ActivityBlocked, App: app, Destination: dst, Domain: domain, Reason: reason}, now)
}

func (a *Activity) add(e Entry, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e.Kind == ActivityAllowed && !a.settings.Allowed {
		return
	}
	e.Count, e.First, e.Last = 1, now.Unix(), now.Unix()
	if !e.valid() {
		return
	}
	a.recordLocked(e)
	if a.counts[e.Kind] > activityLimits[e.Kind]+64 {
		a.trimLocked(now)
	}
	a.dirty = true
	a.revision++
}

func (a *Activity) recordLocked(e Entry) {
	key := e.key()
	e.Count = min(e.Count, maxActivityCount)
	if previous, ok := a.entries[key]; ok {
		e.Count = min(previous.Count+e.Count, maxActivityCount)
		e.First = min(previous.First, e.First)
		if previous.Last > e.Last {
			e.Last = previous.Last
			e.Network = previous.Network
			e.Domain = previous.Domain
		} else if e.Domain == "" {
			e.Domain = previous.Domain
		}
	} else {
		a.counts[e.Kind]++
	}
	a.entries[key] = e
}

func compareActivity(a, b Entry) int {
	return cmp.Or(cmp.Compare(b.Last, a.Last), cmp.Compare(b.Kind, a.Kind),
		cmp.Compare(a.App, b.App), a.Destination.Compare(b.Destination),
		cmp.Compare(a.Domain, b.Domain), cmp.Compare(a.Network, b.Network),
		cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Change, b.Change))
}

func (a *Activity) trimLocked(now time.Time) {
	oldest := now.Add(-a.retention()).Unix()
	a.oldestLast = math.MaxInt64
	for key, entry := range a.entries {
		if entry.Last < oldest {
			delete(a.entries, key)
			a.counts[entry.Kind]--
			a.dirty = true
			a.revision++
		} else {
			a.oldestLast = min(a.oldestLast, entry.Last)
		}
	}
	for kind, limit := range activityLimits {
		if a.counts[kind] <= limit {
			continue
		}
		entries := make([]Entry, 0, a.counts[kind])
		for _, entry := range a.entries {
			if entry.Kind == kind {
				entries = append(entries, entry)
			}
		}
		slices.SortFunc(entries, compareActivity)
		for _, entry := range entries[limit:] {
			delete(a.entries, entry.key())
		}
		a.counts[kind] = limit
		a.dirty = true
		a.revision++
	}
}

// List retains the earlier blocked-attempt API for hosts still using it.
func (a *Activity) List(now time.Time) []Entry {
	return a.view(ActivityFilter{Kind: ActivityBlocked}, now).Entries
}

func (a *Activity) view(filter ActivityFilter, now time.Time) ActivityView {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.trimLocked(now)
	needle := strings.ToLower(strings.TrimSpace(filter.Search))
	entries := make([]Entry, 0, len(a.entries))
	for _, e := range a.entries {
		if filter.Kind != "" && filter.Kind != e.Kind {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(e.App+" "+e.Domain+" "+e.Destination.String()+
			" "+string(e.Change)+" "+string(e.Reason)), needle) {
			continue
		}
		entries = append(entries, e)
	}
	slices.SortFunc(entries, compareActivity)
	return ActivityView{Entries: entries, Settings: a.settings, Recovered: a.recovered, Revision: a.revision}
}

func (a *Activity) setSettings(settings ActivitySettings, now time.Time) error {
	if !settings.valid() {
		return errors.New("choose an Activity retention period from 1 to 30 days")
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	a.ioMu.Lock()
	defer a.ioMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path != "" {
		if err := a.write(a.settingsPath(), data); err != nil {
			return fmt.Errorf("save Activity settings: %w", err)
		}
	}
	a.settings = settings
	a.revision++
	a.trimLocked(now)
	a.expireDamagedLocked(now)
	return nil
}

func (a *Activity) clear() error {
	a.ioMu.Lock()
	defer a.ioMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path != "" {
		if err := removeActivityTemps(a.path); err != nil {
			return err
		}
		if err := os.Remove(a.path + ".broken"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := a.write(a.path, []byte("[]")); err != nil {
			return err
		}
	}
	clear(a.entries)
	clear(a.counts)
	a.oldestLast = 0
	a.dirty = false
	a.recovered = false
	a.damagedAt = time.Time{}
	a.revision++
	return nil
}

func (a *Activity) save(now time.Time) error {
	a.ioMu.Lock()
	defer a.ioMu.Unlock()
	a.mu.Lock()
	a.expireDamagedLocked(now)
	if !a.dirty && (len(a.entries) == 0 || a.oldestLast >= now.Add(-a.retention()).Unix()) {
		a.mu.Unlock()
		return nil
	}
	a.trimLocked(now)
	if !a.dirty || a.path == "" {
		a.mu.Unlock()
		return nil
	}
	entries := make([]Entry, 0, len(a.entries))
	for _, entry := range a.entries {
		entries = append(entries, entry)
	}
	a.dirty = false
	a.mu.Unlock()
	data, err := json.Marshal(entries)
	if err == nil {
		err = a.write(a.path, data)
	}
	if err != nil {
		a.mu.Lock()
		a.dirty = true
		a.mu.Unlock()
	}
	return err
}

func (a *Activity) write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFile(path, data)
}

// writeFile replaces a file atomically, and durably: without the syncs a
// power cut can leave it empty.
func writeFile(path string, data []byte) error {
	return replaceFile(path, func(file *os.File) error {
		_, err := file.Write(data)
		return err
	})
}

func replaceFile(path string, write func(*os.File) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := write(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
