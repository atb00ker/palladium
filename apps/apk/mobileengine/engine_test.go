package mobileengine

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type testPlatform struct{}

func (testPlatform) Owner(int32, string, int32, string, int32) int32 { return -1 }
func (testPlatform) Packages(int32) string                           { return "[]" }
func (testPlatform) Network() string                                 { return "wifi" }
func (testPlatform) Protect(int32) bool                              { return false }
func (testPlatform) TunnelClosed()                                   {}

func TestRuleBackupRoundTrip(t *testing.T) {
	engine, err := Open(t.TempDir(), testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.fw.Close)
	const backup = `{"version":1,"rules":{"apps":[{"app":"com.example.test","mode":"limit","sites":["198.51.100.41"]}]}}`
	if err := engine.ImportRules(backup); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordVpn(true); err != nil {
		t.Fatal(err)
	}
	activity, err := engine.Activity("change", "")
	if err != nil || !strings.Contains(activity, "vpn_up") {
		t.Fatalf("Activity did not capture the VPN change: %s, %v", activity, err)
	}
	for _, invalid := range []string{
		strings.Replace(backup, `"version":1`, `"version":2`, 1),
		strings.Replace(backup, `"limit"`, `"invalid"`, 1),
		backup + "{}",
	} {
		if err := engine.ImportRules(invalid); err == nil {
			t.Fatalf("accepted invalid backup %s", invalid)
		}
	}
	got, err := engine.ExportRules()
	if err != nil {
		t.Fatal(err)
	}
	if got != backup {
		t.Fatalf("export after invalid imports = %s, want %s", got, backup)
	}
}

func TestStopLeavesAndroidDescriptorOpen(t *testing.T) {
	engine, err := Open(t.TempDir(), testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.fw.Close)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	for range 2 {
		if err := engine.Start(int32(fds[0]), "192.168.0.1/24", "wlan0"); err != nil {
			t.Fatal(err)
		}
		if err := engine.Stop(); err != nil {
			t.Fatal(err)
		}
		if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != nil {
			t.Fatalf("engine closed Android's descriptor: %v", err)
		}
	}
}

func TestVersion2PreviewConfirmationAndRestore(t *testing.T) {
	dir := t.TempDir()
	engine, err := Open(dir, testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.fw.Close)
	original := `{"apps":[{"app":"com.example.test","mode":"limit","sites":["198.51.100.41"]}]}`
	candidate := `{"version":2,"apps":[{"app":"com.example.test","mode":"limit","sites":["198.51.100.41"]}]}`
	if err := engine.SetRules(original); err != nil {
		t.Fatal(err)
	}
	if err := engine.SetRules(candidate); err == nil {
		t.Fatal("enabled version 2 without a reviewed confirmation")
	}
	preview, err := engine.PolicyPreview(candidate, "[]")
	if err != nil || !strings.Contains(preview, "Private IPv4 (Wi-Fi)") || engine.Rules() != original {
		t.Fatalf("preview = %s, error = %v, rules = %s", preview, err, engine.Rules())
	}
	if err := engine.ConfirmRules(`{"apps":[]}`, candidate); err == nil || engine.Rules() != original {
		t.Fatal("a stale preview changed the active rules")
	}
	if err := engine.ConfirmRules(original, candidate); err != nil {
		t.Fatal(err)
	}
	backup, err := engine.ExportRules()
	if err != nil || !strings.Contains(backup, candidate) {
		t.Fatalf("export = %s, error = %v", backup, err)
	}
	reopened, err := Open(dir, testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reopened.fw.Close)
	saved, err := reopened.LegacyRules()
	if err != nil || saved != original || reopened.Rules() != candidate {
		t.Fatalf("after reopening, original = %s, active = %s, error = %v", saved, reopened.Rules(), err)
	}
	if err := reopened.ConfirmRules(candidate, saved); err != nil || reopened.Rules() != original {
		t.Fatalf("restored rules = %s, error = %v", reopened.Rules(), err)
	}
}

func TestPolicyPreviewListsConcretePolicyChanges(t *testing.T) {
	engine, err := Open(t.TempDir(), testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.fw.Close)
	const original = `{"apps":[{"app":"com.example.test","mode":"except","sites":["10.0.2.2","fd00:1234::/64"]}]}`
	const candidate = `{"version":2,"apps":[{"app":"com.example.test","mode":"except","sites":["10.0.2.2","fd00:1234::/64"]},{"app":"com.example.added","mode":"allow"}]}`
	if err := engine.SetRules(original); err != nil {
		t.Fatal(err)
	}
	out, err := engine.PolicyPreview(candidate, "[]")
	if err != nil {
		t.Fatal(err)
	}
	var preview policyPreview
	if err := json.Unmarshal([]byte(out), &preview); err != nil {
		t.Fatal(err)
	}
	if preview.PreviousVersion != 1 || preview.Version != 2 || engine.Rules() != original {
		t.Fatalf("preview = %s, active rules = %s", out, engine.Rules())
	}
	if len(preview.Changes) != 2 || preview.Changes[0].App != "com.example.added" || preview.Changes[0].RuleChange != "added" {
		t.Fatalf("rule additions should be visible without a changed example: %s", out)
	}
	for _, label := range []string{"10.0.2.2 (Wi-Fi)", "fd00:1234::/64 (mobile)"} {
		var found bool
		for _, example := range preview.Changes[1].Examples {
			found = found || example.Label == label && example.Before.Allow && !example.After.Allow
		}
		if !found {
			t.Errorf("%s should lose access in the preview: %s", label, out)
		}
	}
}

func TestPolicyPreviewAppliesLegacySystemUIDExemption(t *testing.T) {
	engine, err := Open(t.TempDir(), testPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.fw.Close)
	const apps = `"apps":[
		{"app":"com.example.system","mode":"except","sites":["198.51.100.8"]},
		{"app":"com.example.system.peer","mode":"except","sites":["198.51.100.8"]}
	]`
	const legacy = `{` + apps + `}`
	const local = `{"version":2,` + apps + `}`
	for _, tc := range []struct {
		name, current, candidate    string
		beforeAllowed, afterAllowed bool
	}{
		{"upgrade", legacy, local, true, false},
		{"restore", local, legacy, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := engine.ConfirmRules(engine.Rules(), tc.current); err != nil {
				t.Fatal(err)
			}
			current := engine.Rules()
			out, err := engine.PolicyPreview(tc.candidate, `["com.example.system"]`)
			if err != nil {
				t.Fatal(err)
			}
			var preview policyPreview
			if err := json.Unmarshal([]byte(out), &preview); err != nil {
				t.Fatal(err)
			}
			if engine.Rules() != current || preview.Previous != current {
				t.Fatal("preview changed the active rules")
			}
			if len(preview.Changes) != 1 || preview.Changes[0].App != "com.example.system" ||
				preview.Changes[0].RuleChange != "" {
				t.Fatalf("want an example for only the exempt package's unchanged rule: %s", out)
			}
			examples := preview.Changes[0].Examples
			if len(examples) != 2 {
				t.Fatalf("expected the listed public destination on both networks: %s", out)
			}
			for i, label := range []string{"198.51.100.8 (Wi-Fi)", "198.51.100.8 (mobile)"} {
				example := examples[i]
				if example.Label != label || example.Before.Allow != tc.beforeAllowed || example.After.Allow != tc.afterAllowed {
					t.Errorf("want %s to change from allow=%t to allow=%t: %+v", label, tc.beforeAllowed, tc.afterAllowed, example)
				}
			}
		})
	}
}
