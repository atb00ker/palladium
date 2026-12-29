#!/usr/bin/env bash
# Runs the firewall helper (#32, ADR-003) in a network namespace against a stand-in internet and
# checks what the issue accepts on:
#
# - Block Everything cuts an app off the internet while the LAN and the tailnet stay open;
# - Only These Sites and Everything Except These Sites distinguish TLS names at one address;
# - a rule for a path applies to that program, and one for an AppImage to what runs inside it;
# - a program outside any app's unit does not decide for the apps started after it;
# - a DNS answer nobody asked for opens nothing;
# - a rootless Podman container's connections follow the unit they are made in;
# - other apps and system services are unaffected; blocked attempts reach Activity;
# - a user outside the palladium group cannot change rules;
# - a change from a remote session rolls back unless confirmed, a confirmed one is saved;
# - turned off, the rules stay saved and nothing is blocked, also after a restart; on again they hold;
# - with the helper killed, blocks hold, a new app's traffic waits, and DNS keeps working;
# - a restarted helper loads the saved rules; a flushed ruleset is loaded again; deleting the table leaves nothing of Palladium.
#
#   sudo scripts/test-firewall.sh <palladium-firewalld>
#
# Needs root, cgroup v2 at /sys/fs/cgroup, kernel 5.13 or later, nft, ip, nsenter, setpriv,
# python3, openssl and pasta. The helper runs with the capabilities its unit gives it. Uses the namespaces
# palladium-dev (the device) and palladium-net (LAN at 10.9.0.1, internet at 203.0.113.0/24, a tailnet peer at
# 100.64.0.1) and the cgroup /sys/fs/cgroup/palladium-test, whose
# units stand in for desktop apps; removes them again. `nsenter` keeps /sys/fs/cgroup, which
# `ip netns exec` would hide.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helper=${1-}
[[ -x "$helper" ]] || {
  echo "Usage: $0 <palladium-firewalld>" >&2
  exit 2
}
helper=$(realpath "$helper")
[[ $EUID -eq 0 ]] || {
  echo "Run as root" >&2
  exit 2
}

APP_UID=4242
CGROUP=/sys/fs/cgroup/palladium-test
APPS=$CGROUP/user@$APP_UID.service/app.slice
work=$(mktemp -d)
chmod 0755 "$work"
# The stand-in apps run as another user, who may not read the checkout.
install -m 0755 "$ROOT/scripts/tests/firewall-net.py" "$work/net.py"
install -m 0644 "$ROOT/scripts/tests/firewall-api.py" "$work/api.py"
install -m 0755 "$helper" "$work/palladium-firewalld"
NET=$work/net.py
helper=$work/palladium-firewalld
certificate=$work/site.pem
key=$work/site.key
if [[ -n ${FIREWALL_TEST_TLS_DIR:-} ]]; then
  install -m 0644 "$FIREWALL_TEST_TLS_DIR/site.pem" "$certificate"
  install -m 0600 "$FIREWALL_TEST_TLS_DIR/site.key" "$key"
else
  openssl req -new -x509 -newkey rsa:2048 -noenc -days 2 -subj '/CN=site.test' \
    -addext 'subjectAltName=DNS:site.test,DNS:twin.test,DNS:other.test,IP:203.0.113.2' \
    -keyout "$key" -out "$certificate" >"$work/openssl.log" 2>&1 ||
    { cat "$work/openssl.log" >&2; exit 1; }
  chmod 0600 "$key"
fi
export PALLADIUM_FIREWALL_SOCKET=$work/firewall.sock
daemon=''
server=''
# As setpriv takes them: CAP_NET_ADMIN is +net_admin.
unit=$ROOT/apps/firewall/packaging/palladium-firewalld.service
capabilities=-all$(sed -n 's/^CapabilityBoundingSet=//p' "$unit" | tr ' ' '\n' | sed 's/^CAP_/,+/' | tr -d '\n' | tr '[:upper:]' '[:lower:]')

check() {
  echo "ok: $1"
}
die() {
  echo "FAILED: $*" >&2
  [[ ! -f "$work/daemon.log" ]] || sed 's/^/helper: /' "$work/daemon.log" >&2
  exit 1
}
cleanup() {
  [[ -z "$daemon" ]] || kill -9 "$daemon" 2>/dev/null || true
  [[ -z "$server" ]] || kill "$server" 2>/dev/null || true
  sleep 0.2
  ip netns del palladium-dev 2>/dev/null || true
  ip netns del palladium-net 2>/dev/null || true
  [[ ! -d "$CGROUP" ]] || find "$CGROUP" -depth -type d -exec rmdir {} + 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT

dev() {
  nsenter --net=/run/netns/palladium-dev "$@"
}
start_helper() {
  # Not through dev(): $! must be the helper itself, not a subshell around it.
  nsenter --net=/run/netns/palladium-dev setpriv --bounding-set "$capabilities" --inh-caps -all --no-new-privs \
    "$helper" daemon --rules "$work/rules.json" --state "$work/state" --socket "$PALLADIUM_FIREWALL_SOCKET" \
    --grants "$work/grants.json" --confirm-seconds 4 >> "$work/daemon.log" 2>&1 &
  daemon=$!
  for _ in $(seq 50); do
    [[ -S "$PALLADIUM_FIREWALL_SOCKET" ]] && "$helper" status >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  die "the helper did not start"
}
# Runs the stand-in client as the app with this application ID, in its own unit's cgroup, with
# the interpreter in $python, the variables in $environment and the command in $wrapper before it.
python=$(realpath "$(command -v python3)")
environment=()
wrapper=()
app() {
  local id=$1
  shift
  start_in "$APPS/app-test-$id-1.scope" "$@"
}
start_in() {
  local unit=$1
  shift
  mkdir -p "$unit"
  # shellcheck disable=SC2016 # expanded by the inner shell
  dev sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$unit" \
    setpriv --reuid "$APP_UID" --regid "$APP_UID" --clear-groups \
    env PYTHONHOME="$(python3 -c 'import sys; print(sys.prefix)')" "${environment[@]}" "${wrapper[@]}" "$python" "$NET" "$@"
}
allowed() {
  app "$@" || die "$1 could not: ${*:2}"
}
refused() {
  if app "$@"; then
    die "$1 could: ${*:2}"
  fi
}

fetch() {
  app "$1" fetch "$2" "${4:-8443}" "${3:-0}" "$certificate"
}

allowed_tls() {
  fetch "$@" || die "$1 could not complete verified TLS with $2"
}

refused_tls() {
  local result=0
  fetch "$@" || result=$?
  [[ $result == 42 ]] || die "$1 TLS with $2 returned $result instead of timing out"
}

modprobe -a nfnetlink_queue nft_queue nfnetlink_log nft_log nft_socket 2>/dev/null || true

ip netns add palladium-dev
ip netns add palladium-net
ip link add dev0 netns palladium-dev type veth peer name net0 netns palladium-net
ip -n palladium-dev addr add 10.9.0.2/24 dev dev0
ip -n palladium-net addr add 10.9.0.1/24 dev net0
for address in 203.0.113.1 203.0.113.2 203.0.113.9 100.64.0.1; do
  ip -n palladium-net addr add "$address/32" dev lo
done
for namespace in palladium-dev palladium-net; do
  ip -n "$namespace" link set lo up
done
ip -n palladium-dev link set dev0 up
ip -n palladium-net link set net0 up
ip -n palladium-dev route add default via 10.9.0.1
# As a second VPN adds it: no gateway, and yet not the local network.
ip -n palladium-dev route add 203.0.113.0/24 dev dev0 scope link
# An unrelated service can also use table 52 on a standalone machine.
ip -n palladium-dev route add 203.0.113.1/32 dev dev0 table 52
nsenter --net=/run/netns/palladium-net python3 -I "$NET" serve "$certificate" "$key" &
server=$!
for _ in $(seq 50); do
  dev python3 -I "$NET" connect 203.0.113.1 8080 && break
  sleep 0.1
done

cat > "$work/rules.json" <<RULES
{
  "on": true,
  "rules": {"apps": [
    { "app": "test.blocked", "mode": "block" },
    { "app": "$work/tool", "mode": "block" },
    { "app": "$work/Paint.AppImage", "mode": "block" },
    { "app": "test.limited", "mode": "limit", "sites": ["site.test", "203.0.113.9/32"] },
    { "app": "test.except", "mode": "except", "sites": ["twin.test", "203.0.113.9/32"] }
  ]}
}
RULES
start_helper
grep -q "Firewall: enforcing" <<< "$("$helper" status)" || die "the table is not loaded"
printf '%s\n' '{"version":2,"op":"status"}' |
  "$helper" api |
  python3 -c 'import json, sys; response = json.load(sys.stdin); assert response["ok"] and response["result"]["enforcing"]'

allowed test.other connect 203.0.113.1 8080
dev python3 -I "$NET" connect 203.0.113.1 8080 || die "a system service lost the internet"
check "an app without a rule and system services reach the internet"

allowed test.other connect 203.0.113.1 8080
for _ in $(seq 50); do
  "$helper" activity > "$work/activity"
  grep -Eq 'test.other  203.0.113.1  allowed by Palladium.*x2' "$work/activity" && break
  sleep 0.1
done
grep -Eq 'test.other  203.0.113.1  allowed by Palladium.*x2' "$work/activity" ||
  die "the allowed connections were not folded by app: $(cat "$work/activity")"
dev nft list chain inet palladium capture0 > "$work/activity-chain" ||
  die "the known app has no Activity log chain"
grep -q 'group 43101' "$work/activity-chain" || die "the app chain does not use NFLOG"
if grep -Eq 'test\.other|203\.0\.113\.1' "$work/daemon.log"; then
  die "a connection was written to daemon output"
fi
[[ $(stat -c %a "$work/state") == 700 && $(stat -c %a "$work/state/activity.sqlite") == 600 ]] ||
  die "Activity is not private to root"
check "Activity names an allowed app with no rule and keeps its connections private"

refused test.blocked connect 203.0.113.1 8080
allowed test.blocked connect 10.9.0.1 8080
allowed test.blocked connect 100.64.0.1 8080
allowed test.blocked resolve site.test
check "Block Everything cuts the internet and keeps the LAN, the tailnet and DNS"

# The programs are copies of the interpreter, so the helper sees their own paths.
mkdir -p "$work/mount/usr/bin"
install -m 0755 "$python" "$work/tool"
install -m 0755 "$python" "$work/mount/usr/bin/paint"
stock=$python
python=$work/tool
refused test.tool connect 203.0.113.1 8080
python=$work/mount/usr/bin/paint
allowed test.unpacked connect 203.0.113.1 8080
environment=("APPIMAGE=$work/Paint.AppImage" "APPDIR=$work/mount")
refused test.paint connect 203.0.113.1 8080
python=$stock
allowed test.opened connect 203.0.113.1 8080
environment=()
check "a rule for a path applies to that program, and one for an AppImage only to what runs inside it"

start_in "$APPS" connect 203.0.113.1 8080 || die "a program outside any app's unit lost the internet"
python=$work/tool
refused test.late connect 203.0.113.1 8080
python=$stock
check "a program outside any app's unit does not decide for the apps started after it"

# pasta is the process that carries a rootless container's traffic: it runs as the person, in a
# user namespace, and makes the container's connections with sockets of its own.
wrapper=(pasta --config-net --no-map-gw --quiet --)
allowed test.container connect 203.0.113.1 8080
refused test.blocked connect 203.0.113.1 8080
allowed test.blocked connect 10.9.0.1 8080
wrapper=()
check "a rootless container reaches the internet, and not from a blocked unit"

allowed_tls test.other twin.test
allowed_tls test.limited site.test 9
allowed_tls test.limited site.test 0 853
refused_tls test.limited twin.test
refused_tls test.limited 203.0.113.2
allowed test.limited connect 203.0.113.9 8080
refused test.limited connect 203.0.113.2 8080
refused_tls test.limited other.test
allowed test.limited connect 10.9.0.1 8080
allowed_tls test.except site.test
refused_tls test.except twin.test 9
allowed_tls test.except 203.0.113.2
refused test.except connect 203.0.113.9 8080
check "site-name policies distinguish verified TLS names sharing an address and apply explicit address rules"

"$helper" activity > "$work/activity"
grep -q "test.blocked  203.0.113.1  app blocked" "$work/activity" || die "no Block Everything entry: $(cat "$work/activity")"
grep -q "test.limited  203.0.113.1 (other.test)  not in sites" "$work/activity" ||
  die "no Only These Sites entry: $(cat "$work/activity")"
grep -q "test.limited  203.0.113.2 (twin.test)  not in sites" "$work/activity" ||
  die "no visible name for the blocked connection on the shared address"
grep -q "test.limited  203.0.113.2  not in sites" "$work/activity" ||
  die "the bare address and the visible name were folded together"
check "blocked attempts reach Activity with app, destination, domain and reason"

# Keep the existing default usable while changing the route snapshot and bringing up a VPN link.
dev ip -4 route add default via 10.9.0.1 metric 40
dev ip tuntap add dev fixture-vpn mode tun
dev ip link set fixture-vpn up
for _ in $(seq 50); do
  "$helper" activity > "$work/activity"
  grep -q 'Network changed' "$work/activity" && grep -q 'VPN connected' "$work/activity" && break
  sleep 0.5
done
grep -q 'Network changed' "$work/activity" || die "the network change was not recorded"
grep -q 'VPN connected' "$work/activity" || die "the VPN connection was not recorded"
dev ip link del fixture-vpn
dev ip -4 route del default via 10.9.0.1 metric 40
for _ in $(seq 50); do
  "$helper" activity > "$work/activity"
  grep -q 'VPN disconnected' "$work/activity" && break
  sleep 0.5
done
grep -q 'VPN disconnected' "$work/activity" || die "the VPN disconnection was not recorded"
check "Activity records network and VPN changes"

nsenter --net=/run/netns/palladium-net python3 -I "$NET" forge site.test 203.0.113.1 10.9.0.2
sleep 1
refused test.limited connect 203.0.113.1 8080
check "a DNS answer nobody asked for opens nothing"

if setpriv --reuid "$APP_UID" --regid "$APP_UID" --clear-groups "$helper" block test.other 2>"$work/error"; then
  die "a user outside the palladium group changed rules"
fi
grep -Eq "Permission denied|only root and members of the palladium group" "$work/error" || die "unexpected error: $(cat "$work/error")"
check "a user outside the palladium group cannot change rules"
python3 -I "$work/api.py" "$PALLADIUM_FIREWALL_SOCKET" "$work/grants.json" "$work/rules.json"
check "versioned API scopes, redaction, session binding, expiry and revocation"

# This script runs outside any logind session, so the helper treats it as a remote caller.
grep -q "Applied from a remote session" <<< "$("$helper" block test.other)" || die "the change was not pending"
refused test.other connect 203.0.113.1 8080
grep -q test.other "$work/rules.json" && die "a pending change was saved"
sleep 5
allowed test.other connect 203.0.113.1 8080
check "an unconfirmed remote change rolls back"

"$helper" block test.other >/dev/null
"$helper" confirm >/dev/null
sleep 5
refused test.other connect 203.0.113.1 8080
grep -q test.other "$work/rules.json" || die "the confirmed change was not saved"
check "a confirmed remote change stays and is saved"

"$helper" off > /dev/null
"$helper" confirm > /dev/null
allowed test.blocked connect 203.0.113.1 8080
# The Activity writer runs asynchronously. Observe its commit before testing persistence across SIGKILL.
for _ in $(seq 50); do
  "$helper" activity > "$work/activity"
  grep -Fq 'Firewall turned off' "$work/activity" && break
  sleep 0.1
done
grep -Fq 'Firewall turned off' "$work/activity" || die "Activity did not record the confirmed switch off"
kill -9 "$daemon"
wait "$daemon" 2>/dev/null || true
allowed test.capture-down connect 203.0.113.1 8080
check "an unknown app still connects with Activity loaded and the service killed"
rm -f "$PALLADIUM_FIREWALL_SOCKET"
start_helper
grep -q "Firewall: off" <<< "$("$helper" status)" || die "the restarted helper turned the firewall on"
allowed test.blocked connect 203.0.113.1 8080
"$helper" on > /dev/null
"$helper" confirm > /dev/null
refused test.blocked connect 203.0.113.1 8080
allowed_tls test.limited site.test
check "turned off nothing is blocked, also after a restart, and on again the saved rules hold"
"$helper" activity > "$work/activity"
for change in "Rules changed" "Firewall turned off" "Firewall turned on"; do
  grep -q "$change" "$work/activity" || die "Activity missed $change"
done
check "Activity records rules and firewall switch changes"

kill -9 "$daemon"
wait "$daemon" 2>/dev/null || true
daemon=''
refused test.blocked connect 203.0.113.1 8080
refused test.fresh connect 203.0.113.1 8080
allowed test.limited resolve other.test
allowed test.limited connect 203.0.113.9 8080
refused_tls test.limited site.test
check "with the helper killed, blocks hold, a new app waits and DNS works"

rm -f "$PALLADIUM_FIREWALL_SOCKET"
start_helper
allowed test.fresh connect 203.0.113.1 8080
refused test.other connect 203.0.113.1 8080
refused test.blocked connect 203.0.113.1 8080
check "a restarted helper loads the saved rules and lets new apps through"

kill -9 "$daemon"
wait "$daemon" 2>/dev/null || true
daemon=''
cp "$work/rules.json" "$work/remembered-rules.json"
printf 'damaged activity data' > "$work/state/activity.sqlite"
start_helper
"$helper" activity > "$work/activity" || die "Activity did not recover"
grep -q 'damaged activity file was set aside' "$work/activity" || die "recovery was not reported"
cmp "$work/rules.json" "$work/remembered-rules.json" || die "Activity recovery touched saved rules"
refused test.blocked connect 203.0.113.1 8080
allowed test.other-fresh connect 203.0.113.1 8080
check "a damaged Activity file is set aside and rules still hold"

"$helper" activity-settings 1 off >/dev/null
allowed test.capture-off connect 203.0.113.1 8080
"$helper" activity --json > "$work/activity"
python3 - "$work/activity" <<'PYTHON'
import json
import sys

with open(sys.argv[1]) as source:
    view = json.load(source)
assert view["settings"] == {"retention_days": 1, "allowed": False}
assert all(entry.get("app") != "test.capture-off" for entry in view["entries"])
PYTHON
"$helper" activity --blocked > "$work/activity"
grep -q 'test.blocked  203.0.113.1  app blocked' "$work/activity" || die "blocked-only Activity lost a block"
grep -q 'allowed by Palladium' "$work/activity" && die "the blocked filter included allowed activity"
"$helper" activity-clear >/dev/null
"$helper" activity > "$work/activity"
grep -q 'No firewall activity matches' "$work/activity" || die "Activity did not clear"
check "Blocked Only, one-day retention and Clear use the live Activity store"

# A backup contains only a version and rules, and can be imported.
"$helper" export > "$work/backup.json"
python3 - "$work/backup.json" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as backup:
    document = json.load(backup)
assert set(document) == {"version", "rules"}
assert document["version"] == 1
assert any(rule["app"] == "test.blocked" for rule in document["rules"]["apps"])
PYTHON
"$helper" import "$work/backup.json" >/dev/null
"$helper" confirm >/dev/null
check "a rules-only backup can be exported and restored"

# As Debian's nftables.conf does on a restart or a reload of nftables.service.
dev nft flush ruleset
for _ in $(seq 100); do
  grep -q "Firewall: enforcing" <<< "$("$helper" status)" && break
  sleep 0.1
done
refused test.blocked connect 203.0.113.1 8080
check "after a flush of the ruleset the helper puts its table back"

kill -9 "$daemon"
wait "$daemon" 2>/dev/null || true
daemon=''
dev nft add table inet fixture
dev "$helper" cleanup
dev nft list table inet fixture >/dev/null
if grep -q palladium <<< "$(dev nft list tables)"; then
  die "the Palladium table is still there"
fi
allowed test.blocked connect 203.0.113.1 8080
check "deleting the table, as package removal does, leaves nothing of Palladium"
