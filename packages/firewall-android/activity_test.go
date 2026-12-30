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

func TestActivityCleanSaveExpiresAtExistingCutoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), activityFile)
	oldest := time.Unix(0, 0)
	newer := oldest.Add(2 * time.Second)
	log := loadActivity(path, oldest)
	log.add(Entry{Kind: ActivityChanged, Change: RulesChanged}, oldest)
	log.add(Entry{Kind: ActivityChanged, Change: VpnUp}, newer)
	if err := log.save(newer); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	broken := path + ".broken"
	if err := os.WriteFile(broken, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	damagedAt := oldest.Add(250 * time.Millisecond)
	if err := os.Chtimes(broken, damagedAt, damagedAt); err != nil {
		t.Fatal(err)
	}
	log = loadActivity(path, newer)
	revision := log.revision
	boundary := oldest.Add(MaxAge)
	for _, now := range []time.Time{boundary, boundary.Add(-time.Hour), boundary.Add(750 * time.Millisecond)} {
		if err := log.save(now); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || !os.SameFile(original, info) || log.revision != revision || len(log.entries) != 2 {
			t.Fatalf("save at %v changed unexpired clean history: %v", now, err)
		}
	}
	if _, err := os.Stat(broken); !os.IsNotExist(err) {
		t.Fatalf("clean save did not expire the damaged copy: %v", err)
	}
	if err := log.save(boundary.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var persisted []Entry
	if err := readActivityFile(path, &persisted); err != nil {
		t.Fatal(err)
	}
	if log.revision != revision+1 || len(log.entries) != 1 ||
		len(persisted) != 1 || persisted[0].Change != VpnUp || persisted[0].Last != newer.Unix() {
		t.Fatalf("save did not publish and persist exactly the retained entry: %+v", persisted)
	}
}

func BenchmarkActivitySaveClean(b *testing.B) {
	path := filepath.Join(b.TempDir(), activityFile)
	now := time.Unix(2000, 0)
	log := loadActivity(path, now)
	if err := log.setSettings(ActivitySettings{RetentionDays: 7, Allowed: false}, now); err != nil {
		b.Fatal(err)
	}
	for i := range MaxEntries {
		dst := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		log.add(Entry{Kind: ActivityBlocked, App: "com.example.blocked", Destination: dst, Reason: ReasonApp}, now)
	}
	if err := log.save(now); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := log.save(now); err != nil {
			b.Fatal(err)
		}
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
