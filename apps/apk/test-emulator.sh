#!/usr/bin/env bash
# Installs fixture APKs and runs only on a disposable Android emulator.
set -euo pipefail
cd "$(dirname "$0")/android"
pkg=io.github.atb00ker.palladium
fixture=$pkg.fixture
peer=$fixture.peer
runner=androidx.test.runner.AndroidJUnitRunner
site_endpoint=10.0.2.2

[[ $(adb shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]] || { echo 'A disposable emulator is required.' >&2; exit 1; }
timeout 45 bash -c '
  for attempt in {1..4}; do
    adb wait-for-device
    if [[ $(adb shell id -u | tr -d "\r") == 0 ]]; then exit 0; fi
    # adbd may close the transport before reporting that it restarted.
    adb root || true
    sleep 2
  done
  echo "The disposable emulator did not reconnect as root." >&2
  exit 1
'
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r emulator-fixture/build/outputs/apk/debug/emulator-fixture-debug.apk
adb install -r emulator-fixture/build/outputs/apk/peer/emulator-fixture-peer.apk
adb install -r emulator-fixture/build/outputs/apk/androidTest/debug/emulator-fixture-debug-androidTest.apk
adb shell pm clear "$pkg"
adb shell pm clear "$fixture"
adb shell pm clear "$peer"
package_uid() {
  adb shell cmd package list packages -U "$1" | tr -d '\r' |
    awk -v p="package:$1" '$1 == p { sub(/^uid:/, "", $2); print $2 }'
}
uid=$(package_uid "$pkg")
fixture_uid=$(package_uid "$fixture")
peer_uid=$(package_uid "$peer")
[[ "$uid" =~ ^[0-9]+$ && "$fixture_uid" =~ ^[0-9]+$ && "$peer_uid" =~ ^[0-9]+$ ]]
[[ "$uid" != "$fixture_uid" && "$uid" != "$peer_uid" && "$fixture_uid" != "$peer_uid" ]]

# Only the VPN's re-originated fixture sockets can reach the loopback echo server.
fixture_rule() {
  adb shell iptables -w 5 -t nat "$1" OUTPUT -p tcp -m owner --uid-owner "$uid" -d "$2" --dport "${3:-8765}" -j DNAT --to-destination 10.0.2.2:8765
}
# This probe can echo only if the fixture itself uses an ordinary Android interface.
# Rewriting traffic headed into a TUN would defeat the check.
bypass_probe_rule() {
  adb shell iptables -w 5 -t nat "$1" OUTPUT -p tcp '!' -o 'tun+' -m owner --uid-owner "$fixture_uid" -d 198.51.100.43 --dport 8765 -j DNAT --to-destination 10.0.2.2:8765
}
cleanup() {
  kill "$echo_pid" 2>/dev/null || true
  fixture_rule -D 198.51.100.41 || true
  fixture_rule -D 198.51.100.42 || true
  fixture_rule -D 10.0.2.222 || true
  fixture_rule -D "$site_endpoint" 443 || true
  bypass_probe_rule -D || true
}
python3 - <<'PY' &
import socketserver

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(4096):
                self.request.sendall(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

with Server(("127.0.0.1", 8765), Echo) as server:
    server.serve_forever()
PY
echo_pid=$!
trap cleanup EXIT
fixture_rule -A 198.51.100.41
fixture_rule -A 198.51.100.42
fixture_rule -A 10.0.2.222
bypass_probe_rule -A

# Instrumentation restarts its target process, so the fixture drives Palladium from outside.
run_probe() {
  local result status=0
  result=$(adb shell am instrument -w -e class "$fixture.VpnProbe#$1" "$fixture.test/$runner" | tr -d '\r') || status=$?
  printf '%s\n' "$result"
  if (( status != 0 )) || ! grep -Fxq 'OK (1 test)' <<< "$result"; then
    echo 'Palladium process and resumed activity:'
    timeout 10 adb shell pidof "$pkg" || true
    timeout 10 adb shell dumpsys activity activities | awk '/mResumedActivity|topResumedActivity/' || true
    echo 'Android crash log:'
    timeout 10 adb logcat -d -b crash -t 100 || true
    return 1
  fi
}

status=0
run_probe appliesFirstRuleInBlockedOnlyOnExistingVpn || status=$?

adb shell pm clear "$pkg"
run_probe filtersRestartsAndRecoversFromVpnTakeover || status=$?

# Both names use the emulator's host loopback. Only Palladium's re-originated
# sockets go to the fixture echo port. The NAT counter measures new upstream flows.
adb shell pm clear "$pkg"
adb shell run-as "$pkg" mkdir -p no_backup/firewall
adb shell -T "run-as $pkg tee no_backup/firewall/firewall.json > /dev/null" <<'JSON'
{"version":2,"apps":[{"app":"io.github.atb00ker.palladium.fixture","mode":"limit","sites":["allowed.example"]}]}
JSON
fixture_rule -A "$site_endpoint" 443
run_probe filtersVisibleNamesAtOneAddress || status=$?
if ! site_flows=$(adb shell iptables -w 5 -t nat -nvxL OUTPUT | tr -d '\r' |
  awk -v ip="$site_endpoint" '$3 == "DNAT" && ($9 == ip || $9 == ip "/32") && /dpt:443([[:space:]]|$)/ { count++; packets=$1 }
    END { if (count != 1) exit 1; print packets }'); then
  echo 'Could not read the upstream flow counter for the site probes.' >&2
  status=1
elif [[ "$site_flows" != 1 ]]; then
  echo "Expected one upstream flow across the two site probes, found $site_flows." >&2
  status=1
else
  echo 'Site probes opened exactly one upstream flow.'
fi

adb shell pm clear "$pkg"
adb shell run-as "$pkg" mkdir -p no_backup/firewall
adb shell -T "run-as $pkg tee no_backup/firewall/firewall.json > /dev/null" <<'JSON'
{"apps":[
  {"app":"io.github.atb00ker.palladium.fixture","mode":"limit",
   "sites":["10.0.2.2","198.51.100.41","peer.example"]},
  {"app":"io.github.atb00ker.palladium.fixture.peer","mode":"except",
   "sites":["10.0.2.2","198.51.100.41","peer.example"],
   "networks":{"wifi":true,"mobile":false}}
]}
JSON
run_probe filtersPrivateAndPublicDestinationsByRealAppUid || status=$?

if [[ -n ${PALLADIUM_SCREENSHOT_DIR:-} ]]; then
  mkdir -p "$PALLADIUM_SCREENSHOT_DIR"
  for name in legacy preview active editor rollback; do
    adb exec-out run-as "$fixture" cat "files/destination-$name.png" > "$PALLADIUM_SCREENSHOT_DIR/$name.png"
    [[ -s "$PALLADIUM_SCREENSHOT_DIR/$name.png" ]]
  done
fi

exit "$status"
