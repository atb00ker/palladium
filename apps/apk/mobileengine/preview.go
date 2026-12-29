package mobileengine

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	firewall "github.com/atb00ker/palladium/packages/firewall-android"
)

const (
	maxPreviewApps    = 100
	maxListedExamples = 8
)

// PolicyPreview compares candidate rules with the current policy without
// touching the VPN or saved data. legacyExemptPackages is a JSON array
// of installed Android packages whose app ID was exempt in version 1.
func (e *Engine) PolicyPreview(document, legacyExemptPackages string) (string, error) {
	_, after, err := parsePolicy(document)
	if err != nil {
		return "", err
	}
	previous := e.Rules()
	_, before, err := parsePolicy(previous)
	if err != nil {
		return "", err
	}
	var packages []string
	if err := json.Unmarshal([]byte(legacyExemptPackages), &packages); err != nil {
		return "", fmt.Errorf("read installed version 1 exemptions: %w", err)
	}
	exempt := make(map[string]bool, len(packages))
	for _, name := range packages {
		exempt[name] = true
	}
	result := policyPreview{
		Previous: previous, PreviousVersion: before.Version(), Version: after.Version(), Changes: []policyChange{},
	}
	for _, app := range previewApps(before, after) {
		review := e.compareApp(app, before, after, exempt[app.id])
		if len(review.Examples) == 0 && review.RuleChange == "" {
			continue
		}
		if len(result.Changes) == maxPreviewApps {
			result.AdditionalChanges++
			continue
		}
		result.Changes = append(result.Changes, review)
	}
	return serialize(result)
}

type policyPreview struct {
	PreviousVersion   firewall.PolicyVersion `json:"previous_version"`
	Previous          string                 `json:"previous"`
	Version           firewall.PolicyVersion `json:"version"`
	Changes           []policyChange         `json:"changes"`
	AdditionalChanges int                    `json:"additional_changes"`
}

type policyChange struct {
	App        string           `json:"app"`
	RuleChange string           `json:"rule_change,omitempty"`
	Examples   []verdictExample `json:"examples"`
}

type verdictExample struct {
	Label  string           `json:"label"`
	Before firewall.Verdict `json:"before"`
	After  firewall.Verdict `json:"after"`
}

type reviewApp struct {
	id            string
	before, after *firewall.App
}

func previewApps(before, after *firewall.VersionedPolicy) []reviewApp {
	byID := make(map[string]reviewApp)
	for i := range before.Policy().Apps {
		rule := &before.Policy().Apps[i]
		byID[rule.App] = reviewApp{id: rule.App, before: rule}
	}
	for i := range after.Policy().Apps {
		rule := &after.Policy().Apps[i]
		joined := byID[rule.App]
		joined.id, joined.after = rule.App, rule
		byID[rule.App] = joined
	}
	apps := make([]reviewApp, 0, len(byID))
	for _, app := range byID {
		apps = append(apps, app)
	}
	slices.SortFunc(apps, func(a, b reviewApp) int { return cmp.Compare(a.id, b.id) })
	return apps
}

type previewDestination struct {
	label   string
	address netip.Addr
	path    firewall.Path
}

var previewDestinations = []previewDestination{
	{"Public IPv4", netip.MustParseAddr("203.0.113.8"), firewall.Internet},
	{"Public IPv6", netip.MustParseAddr("2001:db8::8"), firewall.Internet},
	{"Private IPv4", netip.MustParseAddr("192.168.1.1"), firewall.LAN},
	{"Private IPv6", netip.MustParseAddr("fd00::1"), firewall.LAN},
	{"Link-local IPv6", netip.MustParseAddr("fe80::1"), firewall.LinkLocal},
	{"VPN peer", netip.MustParseAddr("100.100.10.8"), firewall.Tailnet},
	{"Local DNS server", netip.MustParseAddr("192.168.1.53"), firewall.DNS},
}

func (e *Engine) compareApp(app reviewApp, before, after *firewall.VersionedPolicy, legacyExempt bool) policyChange {
	result := policyChange{App: app.id, Examples: []verdictExample{}}
	switch {
	case app.before == nil:
		result.RuleChange = "added"
	case app.after == nil:
		result.RuleChange = "removed"
	case !reflect.DeepEqual(app.before, app.after):
		result.RuleChange = "edited"
	}
	beforeRule, afterRule := app.before, app.after
	if legacyExempt {
		if before.Version() == firewall.PolicyV1 {
			beforeRule = nil
		}
		if after.Version() == firewall.PolicyV1 {
			afterRule = nil
		}
	}
	for _, sample := range append(e.listedDestinations(app), previewDestinations...) {
		for _, medium := range []firewall.Medium{firewall.WiFi, firewall.Mobile} {
			connection := firewall.Connection{Destination: sample.address, Path: sample.path, Network: medium}
			old := before.VerdictFor(beforeRule, connection).Verdict
			next := after.VerdictFor(afterRule, connection).Verdict
			if old.Allow != next.Allow {
				label := sample.label + " (Wi-Fi)"
				if medium == firewall.Mobile {
					label = sample.label + " (mobile)"
				}
				result.Examples = append(result.Examples, verdictExample{Label: label, Before: old, After: next})
			}
		}
	}
	return result
}

// Sample a listed range at its network address. Prefer local entries so a
// long public list cannot hide the destination affected by a coverage change.
func (e *Engine) listedDestinations(app reviewApp) []previewDestination {
	seen := make(map[netip.Prefix]bool)
	var examples []previewDestination
	for _, local := range []bool{true, false} {
		for _, rule := range []*firewall.App{app.after, app.before} {
			if rule == nil {
				continue
			}
			for _, prefix := range rule.Prefixes {
				if seen[prefix] {
					continue
				}
				address := prefix.Addr()
				path := e.fw.DestinationPath(address)
				if (path != firewall.Internet) != local {
					continue
				}
				seen[prefix] = true
				label := prefix.String()
				if prefix.IsSingleIP() {
					label = address.String()
				}
				examples = append(examples, previewDestination{label: label, address: address, path: path})
				if len(examples) == maxListedExamples {
					return examples
				}
			}
		}
	}
	return examples
}
