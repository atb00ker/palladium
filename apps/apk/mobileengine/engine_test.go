package mobileengine

import (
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
		if err := engine.Start(int32(fds[0]), "192.168.0.1/24"); err != nil {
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
