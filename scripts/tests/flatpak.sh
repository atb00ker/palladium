#!/usr/bin/env bash
# Installs the Flatpak, uses it without and with the helper package and changes real rules through
# it. Run as a normal user with sudo, in a disposable virtual machine with AppArmor only.
# Usage: scripts/tests/flatpak.sh FLATPAK HELPER_PACKAGE
set -euo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR

bundle="$(realpath "$1")"
helper="$(realpath "$2")"
app=io.github.atb00ker.palladium
host=io.github.atb00ker.PalladiumHost
version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$(dirname "$0")/../../Cargo.toml" | head -1)"
folder=/srv/palladium-test

if [[ ! -d "${XDG_RUNTIME_DIR-}" ]]; then
  XDG_RUNTIME_DIR="$(mktemp -d)"
  export XDG_RUNTIME_DIR
fi
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user --noninteractive "$bundle" >/dev/null

inside() { flatpak run --command="$1" "$app" "${@:2}"; }
# Asks what the window asks, from inside the sandbox. gdbus escapes some of the answer.
ask() {
  inside gdbus call --session --timeout 60 --dest "$host" --object-path "/${host//.//}" \
    --method "$host.Ask" "$version" "'$1'" 2>&1 | tr -d '\134' || true
}
expect() {
  if [[ "$1" != *"$2"* ]]; then
    printf 'Expected %s in:\n%.2000s\n' "$2" "$1" >&2
    exit 1
  fi
}
# The window stays open until the timeout ends it.
start() {
  # shellcheck disable=SC2016 # The inner shell reads the name from its own $0.
  timeout --kill-after=5 40 xvfb-run -a sh -c \
    'timeout 30 flatpak run "$0" & xdotool search --sync --onlyvisible --name "^Palladium$" && echo SHOWN; wait' \
    "$app" >/tmp/window.log 2>&1 || true
  cat /tmp/window.log
  grep -q '^SHOWN$' /tmp/window.log
  if grep -qE "dap\.app\.failed|panicked" /tmp/window.log; then
    echo "The window failed" >&2
    exit 1
  fi
}

echo "The sandbox reaches no policy, no files of the person and no other service"
# shellcheck disable=SC2016 # The shell in the sandbox reads its own home.
[[ "$(inside sh -c 'ls -d /etc/apparmor.d /run/host/etc "$HOME/.bashrc" /usr/lib/palladium 2>/dev/null || true')" == "" ]]
expect "$(inside gdbus call --session --timeout 5 --dest org.freedesktop.secrets \
  --object-path /org/freedesktop/secrets --method org.freedesktop.DBus.Peer.Ping 2>&1 || true)" "rror"

echo "Without the helper"
[[ ! -e /usr/lib/palladium/host ]]
expect "$(ask '"overview"')" "ServiceUnknown"
start

echo "With the helper"
sudo apt-get install -y -qq --no-install-recommends "$helper" >/dev/null
expect "$(ask '"overview"')" '"problem":null'
expect "$(ask '{"tool":{"name":"list_apps","arguments":{}}}')" '"with_rules"'
expect "$(ask '{"run":"/bin/sh"}')" "Invalid request."
expect "$(version=0.0.0 ask '"overview"')" '"other_version"'
start

echo "Changes"
sudo install -D /usr/bin/cat "$folder/reader"
echo private | sudo tee "$folder/secret" >/dev/null
add='{"change":{"add":{"paths":["'$folder'/reader"],"rules":[{"kind":"file","path":"'$folder'/secret","access":"block"}]}}}'

# Nobody can answer a prompt here, so polkit refuses.
expect "$(ask "$add")" "Authorization failed"
# What pkexec does when a person closes the prompt.
printf '#!/bin/sh\nexit 126\n' >/tmp/cancelled
chmod 755 /tmp/cancelled
sudo mount --bind /tmp/cancelled /usr/bin/pkexec
expect "$(ask "$add")" '"is_cancelled":true'
sudo umount /usr/bin/pkexec
[[ "$("$folder/reader" "$folder/secret")" == private ]]

# Stands in for the person who types the password.
sudo tee /etc/polkit-1/rules.d/10-palladium-test.rules >/dev/null <<EOF
polkit.addRule(function(action, subject) {
  if (action.id == "io.github.atb00ker.palladium.apply" && subject.user == "$USER") {
    return polkit.Result.YES;
  }
});
EOF
# Palladium shows a general message, so the parser's own words go to a file.
sudo cp /usr/sbin/apparmor_parser /usr/local/sbin/real-parser
cat >/tmp/parser <<'EOF'
#!/bin/bash
cat >/tmp/parser.input
/usr/local/sbin/real-parser "$@" </tmp/parser.input 2>/tmp/parser.errors
code=$?
{ echo "$* ended with $code"; cat /tmp/parser.errors; [[ $code == 0 ]] || strings /tmp/parser.input; } >>/tmp/parser.log
cat /tmp/parser.errors >&2
exit $code
EOF
chmod 755 /tmp/parser
sudo mount --bind /tmp/parser /usr/sbin/apparmor_parser
for _ in {1..10}; do
  answer="$(ask "$add")"
  [[ "$answer" != *"Authorization failed"* ]] && break
  sleep 1
done
sudo umount /usr/sbin/apparmor_parser
uname -r
apparmor_parser --version
sudo cat /tmp/parser.log
expect "$answer" '"answer":null'
if "$folder/reader" "$folder/secret" 2>/dev/null; then
  echo "The rule had no effect" >&2
  exit 1
fi
expect "$(ask '"overview"')" "$folder/reader"
echo "FLATPAK PASSED"
