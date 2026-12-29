package mobileengine

import (
	"cmp"
	"net/netip"
	"slices"

	firewall "github.com/atb00ker/palladium/packages/firewall-android"
)

const maxPreviewApps = 100

// PolicyPreview compares candidate rules with the current policy without
// touching the VPN or saved data.
func (e *Engine) PolicyPreview(document string) (string, error) {
	_, after, err := parsePolicy(document)
	if err != nil {
		return "", err
	}
	previous := e.Rules()
	_, before, err := parsePolicy(previous)
	if err != nil {
		return "", err
	}
	result := policyPreview{
		Previous: previous, Version: after.Version(), Changes: []policyChange{},
	}
	for _, app := range previewApps(before, after) {
		review := compareApp(app, before, after)
		if len(review.Examples) == 0 {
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
	Previous          string                 `json:"previous"`
	Version           firewall.PolicyVersion `json:"version"`
	Changes           []policyChange         `json:"changes"`
	AdditionalChanges int                    `json:"additional_changes"`
}

type policyChange struct {
	App      string           `json:"app"`
	Examples []verdictExample `json:"examples"`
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

var previewDestinations = []struct {
	label   string
	address netip.Addr
	path    firewall.Path
}{
	{"Public IPv4", netip.MustParseAddr("203.0.113.8"), firewall.Internet},
	{"Public IPv6", netip.MustParseAddr("2001:db8::8"), firewall.Internet},
	{"Private IPv4", netip.MustParseAddr("192.168.1.1"), firewall.LAN},
	{"Private IPv6", netip.MustParseAddr("fd00::1"), firewall.LAN},
	{"Link-local IPv6", netip.MustParseAddr("fe80::1"), firewall.LinkLocal},
	{"VPN peer", netip.MustParseAddr("100.100.10.8"), firewall.Tailnet},
	{"Local DNS server", netip.MustParseAddr("192.168.1.53"), firewall.DNS},
}

func compareApp(app reviewApp, before, after *firewall.VersionedPolicy) policyChange {
	result := policyChange{App: app.id}
	for _, sample := range previewDestinations {
		for _, medium := range []firewall.Medium{firewall.WiFi, firewall.Mobile} {
			connection := firewall.Connection{Destination: sample.address, Path: sample.path, Network: medium}
			old := before.VerdictFor(app.before, connection).Verdict
			next := after.VerdictFor(app.after, connection).Verdict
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
