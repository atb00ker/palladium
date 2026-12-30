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
	"testing"
)

func TestVersion2AndroidRouteVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "spec", "firewall", "android-routes-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Rules json.RawMessage
		UIDs  map[int][]string
		Cases []struct {
			Name, Destination, Expect string
			UID                       int32
			Medium                    Medium
			UDP                       bool
			Exit                      bool
			NameOnFlow                string `json:"name_on_flow"`
			NoVPNDial                 bool   `json:"no_vpn_dial"`
			NoExitDial                bool   `json:"no_exit_dial"`
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			host := &fakeHost{packages: vectors.UIDs}
			host.uid.Store(tc.UID)
			host.network.Store(WiFi)
			if tc.Medium != "" {
				host.network.Store(tc.Medium)
			}
			direct := errors.New("direct")
			vpn := errors.New("vpn_dial")
			exit := errors.New("exit_dial")
			options := Options{
				DestinationPolicyV2: true,
				DialContext:         func(context.Context, string, string) (net.Conn, error) { return nil, direct },
			}
			if !tc.NoVPNDial {
				options.TailnetDialContext = func(context.Context, string, string) (net.Conn, error) { return nil, vpn }
			}
			if !tc.NoExitDial {
				options.ExitDialContext = func(context.Context, string, string) (net.Conn, error) { return nil, exit }
			}
			fw, err := New(t.TempDir(), host, options)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(fw.Close)
			if err := fw.SetRules(vectors.Rules); err != nil {
				t.Fatal(err)
			}
			fw.SetRoutes(Routes{Connected: true, Exit: tc.Exit, Tailscale: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}})
			destination := netip.MustParseAddrPort(tc.Destination)
			p := packet{proto: protoTCP, src: phoneAddr, dst: destination.Addr(), sport: 40_000, dport: destination.Port(), tcpFlags: 0x02}
			if tc.UDP {
				p.proto = protoUDP
			}
			got := map[Action]string{Drop: "drop", Forward: "direct", ToTailscale: "vpn"}[fw.decide(p)]
			if site, _, ok := fw.forwardRoute(p.flow()); ok && site != nil {
				dial := fw.checkSite(p.flow(), site, tc.NameOnFlow)
				got = "drop"
				if dial != nil {
					_, err := dial(context.Background(), "tcp", tc.Destination)
					got = err.Error()
				}
			}
			if got != tc.Expect {
				t.Fatalf("route = %s, want %s", got, tc.Expect)
			}
		})
	}
}

func TestVersion2ResetsForwarding(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{10001: {"org.example.app"}, 10002: {"org.example.other"}}}
	host.uid.Store(10001)
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{DestinationPolicyV2: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fw.Close)
	if err := fw.SetRules([]byte(`{"version":2,"apps":[{"app":"org.example.app","mode":"limit","sites":["10.0.0.8"],"networks":{"wifi":true,"mobile":false}},{"app":"org.example.other","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	p := packet{proto: protoUDP, src: phoneAddr, dst: netip.MustParseAddr("10.0.0.8"), sport: 40_000, dport: 53}
	if got := fw.decide(p); got != Forward {
		t.Fatalf("Wi-Fi resolver = %v, want Forward", got)
	}
	_, epoch, ok := fw.forwardRoute(p.flow())
	if !ok {
		t.Fatal("allowed resolver has no forwarding lifetime")
	}
	host.uid.Store(10002)
	if got := fw.decide(p); got != Drop || epoch.Err() == nil {
		t.Fatalf("UDP tuple re-used by blocked UID = %v, previous forwarding = %v", got, epoch.Err())
	}
	host.uid.Store(10001)
	if got := fw.decide(p); got != Forward {
		t.Fatalf("restored Wi-Fi owner = %v, want Forward", got)
	}
	_, epoch, ok = fw.forwardRoute(p.flow())
	if !ok {
		t.Fatal("restored resolver has no forwarding lifetime")
	}
	host.network.Store(Mobile)
	fw.SetRoutes(Routes{})
	if got := fw.decide(p); got != Drop || epoch.Err() == nil {
		t.Fatalf("mobile resolver = %v, previous forwarding = %v", got, epoch.Err())
	}
	host.network.Store(WiFi)
	fw.StopForwarding()
	if got := fw.decide(p); got != Forward {
		t.Fatalf("Wi-Fi resolver after reconnect = %v, want Forward", got)
	}
}

func TestVersion2RequiresHostCoverage(t *testing.T) {
	dir := t.TempDir()
	host := &fakeHost{}
	document := []byte(`{"version":2,"apps":[{"app":"org.example.app","mode":"block"}]}`)
	legacy, err := New(dir, host, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.SetRules(document); err == nil {
		t.Fatal("activated version 2 with no host coverage declaration")
	}
	legacy.Close()
	enabled, err := New(dir, host, Options{DestinationPolicyV2: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := enabled.SetRules(document); err != nil {
		t.Fatal(err)
	}
	enabled.Close()
	if _, err := New(dir, host, Options{}); err == nil {
		t.Fatal("opened version 2 storage with no host coverage declaration")
	}
}

func TestSystemPackageVersionAndResolverAttribution(t *testing.T) {
	host := &fakeHost{packages: map[int][]string{dnsUID: {"org.example.resolver"}}}
	host.uid.Store(dnsUID)
	host.network.Store(WiFi)
	fw, err := New(t.TempDir(), host, Options{DestinationPolicyV2: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fw.Close)
	p := packet{
		proto: protoTCP, src: phoneAddr, dst: netip.MustParseAddr("198.51.100.8"),
		sport: 40_000, dport: 853, tcpFlags: 0x02,
	}
	if err := fw.SetRules([]byte(`{"apps":[{"app":"org.example.resolver","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	if got := fw.decide(p); got != Forward {
		t.Fatalf("legacy system package: got %v, want Forward", got)
	}
	if err := fw.SetRules([]byte(`{"version":2,"apps":[{"app":"org.example.resolver","mode":"block"}]}`)); err != nil {
		t.Fatal(err)
	}
	if got := fw.decide(p); got != Drop {
		t.Fatalf("attributed resolver UID with a block rule: got %v, want Drop", got)
	}
}
