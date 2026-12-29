package firewall

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestActivitySettingsAndSeparateLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), activityFile)
	now := time.Now().Truncate(time.Second)
	log := loadActivity(path, now)
	dst := netip.MustParseAddr("198.51.100.5")
	blocked := Entry{Kind: ActivityBlocked, App: "com.example.test", Destination: dst, Reason: ReasonApp, Network: WiFi}
	log.add(blocked, now)
	log.add(blocked, now.Add(time.Second))
	log.add(Entry{Kind: ActivityChanged, Change: NetworkChanged, Network: Mobile}, now)
	for i := range maxAllowed + 100 {
		address := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		log.add(Entry{Kind: ActivityAllowed, App: "com.example.other", Destination: address}, now)
	}
	if got := log.view(ActivityFilter{Kind: ActivityAllowed}, now); len(got.Entries) != maxAllowed {
		t.Fatalf("allowed entries = %d, want %d", len(got.Entries), maxAllowed)
	}
	blockedView := log.view(ActivityFilter{Kind: ActivityBlocked, Search: "EXAMPLE.TEST"}, now)
	if len(blockedView.Entries) != 1 || blockedView.Entries[0].Count != 2 {
		t.Fatalf("allowed burst displaced or changed blocked history: %+v", blockedView)
	}
	if err := log.setSettings(ActivitySettings{RetentionDays: 0}, now); err == nil {
		t.Fatal("invalid retention accepted")
	}
	settings := ActivitySettings{RetentionDays: 1, Allowed: false}
	if err := log.setSettings(settings, now); err != nil {
		t.Fatal(err)
	}
	log.add(Entry{Kind: ActivityAllowed, App: "com.example.disabled", Destination: dst}, now)
	if got := log.view(ActivityFilter{Search: "disabled"}, now); len(got.Entries) != 0 {
		t.Fatalf("recorded an allowed connection while disabled: %+v", got.Entries)
	}
	if err := log.save(now); err != nil {
		t.Fatal(err)
	}
	log = loadActivity(path, now.Add(24*time.Hour+2*time.Second))
	view := log.view(ActivityFilter{}, now.Add(24*time.Hour+2*time.Second))
	if view.Settings != settings || len(view.Entries) != 0 {
		t.Fatalf("retention or settings changed on restart: %+v", view)
	}
}

func TestActivityRecoversAndClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), activityFile)
	now := time.Now()
	if err := os.WriteFile(path, []byte(`[{"app":"com.example.test"`), 0o600); err != nil {
		t.Fatal(err)
	}
	log := loadActivity(path, now)
	if view := log.view(ActivityFilter{}, now); !view.Recovered || len(view.Entries) != 0 {
		t.Fatalf("did not signal damage and start a fresh history: %+v", view)
	}
	if _, err := os.Stat(path + ".broken"); err != nil {
		t.Fatal(err)
	}
	log.add(Entry{Kind: ActivityChanged, Change: RulesChanged}, now)
	if err := log.save(now); err != nil {
		t.Fatal(err)
	}
	log = loadActivity(path, now)
	if view := log.view(ActivityFilter{}, now); !view.Recovered || len(view.Entries) != 1 {
		t.Fatalf("did not resume after recovery: %+v", view)
	}
	if err := log.clear(); err != nil {
		t.Fatal(err)
	}
	log = loadActivity(path, now)
	if view := log.view(ActivityFilter{}, now); view.Recovered || len(view.Entries) != 0 {
		t.Fatalf("Clear did not persist: %+v", view)
	}
	if _, err := os.Stat(path + ".broken"); !os.IsNotExist(err) {
		t.Fatalf("Clear left the damaged history behind: %v", err)
	}
}

func TestActivityKilledBeforeReplace(t *testing.T) {
	if path := os.Getenv("PALLADIUM_ACTIVITY_TEST_PATH"); path != "" {
		err := replaceFile(path, func(file *os.File) error {
			if _, err := file.WriteString(`[{"partial":`); err != nil {
				return err
			}
			if err := file.Sync(); err != nil {
				return err
			}
			fmt.Println("partial snapshot on disk")
			time.Sleep(30 * time.Second)
			return nil
		})
		t.Fatalf("writer was not killed: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, activityFile)
	now := time.Now()
	log := loadActivity(path, now)
	log.add(Entry{Kind: ActivityChanged, Change: RulesChanged}, now)
	if err := log.save(now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestActivityKilledBeforeReplace$")
	cmd.Env = append(os.Environ(), "PALLADIUM_ACTIVITY_TEST_PATH="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := bufio.NewScanner(stdout)
	if !ready.Scan() || ready.Text() != "partial snapshot on disk" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("writer did not reach the temporary snapshot: %v %q", ready.Err(), ready.Text())
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	log = loadActivity(path, now)
	view := log.view(ActivityFilter{}, now)
	if view.Recovered || len(view.Entries) != 1 || view.Entries[0].Change != RulesChanged {
		t.Fatalf("interrupted write damaged the committed snapshot: %+v", view)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name() != activityFile {
		t.Fatalf("abandoned temporary history still exists: %v", files)
	}
}
