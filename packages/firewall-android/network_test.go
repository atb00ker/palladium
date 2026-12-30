// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT

package firewall

import (
	"net/netip"
	"testing"
)

type networkCountingHost struct {
	fakeHost
	calls int
}

func (h *networkCountingHost) Network() Medium {
	h.calls++
	return WiFi
}

func TestActivityNetworkLookupOnDemand(t *testing.T) {
	const app = "org.example.client"
	wifi, mobile := false, true
	cases := []struct {
		name        string
		version     PolicyVersion
		proto       uint8
		destination string
		allowed     bool
		routes      Routes
		packages    []string
		rules       []AppRule
		action      Action
		kind        ActivityKind
		calls       int
	}{
		{name: "IPv4 public TCP", version: PolicyV2, proto: protoTCP, destination: "192.0.2.10", packages: []string{app}, action: Forward},
		{name: "IPv4 private UDP", version: PolicyV2, proto: protoUDP, destination: "10.0.0.10", packages: []string{app}, action: Forward},
		{name: "IPv6 public UDP", version: PolicyV2, proto: protoUDP, destination: "2001:db8::10", packages: []string{app}, action: Forward},
		{name: "IPv6 private TCP", version: PolicyV2, proto: protoTCP, destination: "fd00::10", packages: []string{app}, action: Forward},
		{name: "legacy public TCP", version: PolicyV1, proto: protoTCP, destination: "192.0.2.10", packages: []string{app}, action: Forward},
		{name: "allowed capture", version: PolicyV2, proto: protoUDP, destination: "fd00::10", allowed: true, packages: []string{app}, action: Forward, kind: ActivityAllowed, calls: 1},
		{name: "network rule on shared UID", version: PolicyV2, proto: protoTCP, destination: "fd00::10", packages: []string{app, "org.example.sibling"}, rules: []AppRule{{App: "org.example.sibling", Mode: Allow, Networks: &Networks{WiFi: &wifi, Mobile: &mobile}}}, action: Drop, kind: ActivityBlocked, calls: 1},
		{name: "combined mode", version: PolicyV2, proto: protoUDP, destination: "192.0.2.10", routes: Routes{Connected: true, Exit: true}, packages: []string{app}, action: ToTailscale, calls: 1},
		{name: "unknown owner", version: PolicyV2, proto: protoTCP, destination: "192.0.2.10", rules: []AppRule{{App: app, Mode: Block}}, action: Drop},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const uid = 10001
			host := &networkCountingHost{
				fakeHost: fakeHost{packages: map[int][]string{uid: tc.packages}},
			}
			fw, err := New(t.TempDir(), host, Options{DestinationPolicyV2: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(fw.Close)
			if err := fw.SetActivitySettings(ActivitySettings{RetentionDays: 7, Allowed: tc.allowed}); err != nil {
				t.Fatal(err)
			}
			policy, err := (PolicyDocument{Version: tc.version, Apps: tc.rules}).Validate()
			if err != nil {
				t.Fatal(err)
			}
			p := packet{proto: tc.proto, dst: netip.MustParseAddr(tc.destination), dport: 443}
			action, _, _, event, _ := fw.newFlow(p, tc.routes, policy, fw.now(), fw.generation, uid, true)
			if action != tc.action || event.Kind != tc.kind || host.calls != tc.calls {
				t.Fatalf("action=%v and Activity kind=%q with %d network calls, want action=%v, kind=%q and %d calls",
					action, event.Kind, host.calls, tc.action, tc.kind, tc.calls)
			}
			if tc.kind != "" && event.Network != WiFi {
				t.Fatalf("Activity network=%q, want %q", event.Network, WiFi)
			}
		})
	}
}
