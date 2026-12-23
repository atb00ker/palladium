#!/usr/bin/env bash
# What a release consists of. The workflows use it, and it changes nothing on GitHub.
#   release.sh check TAG           Fails unless every version file and the tag agree
#   release.sh collect FROM INTO   Checks the built packages in FROM and puts the release into INTO
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"

fail() {
  echo "$1" >&2
  exit 1
}

check() {
  [[ "$1" == "v$version" ]] || fail "The tag is $1 and Cargo.toml has version $version."
  local file
  for file in package.json apps/web/package.json apps/dap/package.json apps/dap/tauri.conf.json; do
    [[ "$(jq -r .version "$file")" == "$version" ]] || fail "$file has another version than Cargo.toml."
  done
}

# Name, kind, what is inside and what it needs, in the order of the manifest.
files() {
  cat <<EOF
palladium_${version}_amd64.deb|deb|window, helper, palladiumctl|glibc 2.39, WebKitGTK 4.1, polkit
palladium-$version-1.x86_64.rpm|rpm|window, helper, palladiumctl|glibc 2.39, WebKitGTK 4.1, polkit
palladium-$version-x86_64.AppImage|appimage|window|glibc 2.35, the helper to change rules
palladium-$version-x86_64.flatpak|flatpak|window|Flatpak, the helper to see and change rules
palladium-helper_${version}_amd64.deb|deb|helper, palladiumctl|polkit
palladium-helper-$version-1.x86_64.rpm|rpm|helper, palladiumctl|polkit
EOF
}

collect() {
  local from into name kind contains requires list
  from="$(realpath "$1")"
  into="$2"
  mkdir -p "$into"
  [[ -z "$(ls -A "$into")" ]] || fail "$into is not empty."

  # Each build job wrote the checksums of what it built.
  for list in "$from"/*/SHA256SUMS; do
    (cd "$(dirname "$list")" && sha256sum --check --strict --quiet SHA256SUMS)
  done
  while IFS='|' read -r name kind contains requires; do
    cp "$from"/*/"$name" "$into/"
    jq -n --arg name "$name" --arg kind "$kind" --arg contains "$contains" --arg requires "$requires" \
      --argjson size "$(stat -c %s "$into/$name")" \
      --arg sha256 "$(sha256sum "$into/$name" | cut -d' ' -f1)" \
      '{name: $name, kind: $kind, architecture: "x86_64", contains: ($contains / ", "),
        requires: ($requires / ", "), size: $size, sha256: $sha256}'
  done < <(files) | jq -s --arg version "$version" --arg commit "$(git rev-parse HEAD)" \
    '{name: "palladium", version: $version, commit: $commit, license: "MIT",
      source: "https://github.com/atb00ker/palladium", files: .}' >"$into/manifest.json"
  cp LICENSE "$from"/palladium-packages/THIRD-PARTY-LICENSES "$into/"
  # The shell lists the files before it creates SHA256SUMS.
  (cd "$into" && sha256sum -- * >SHA256SUMS)
}

case "${1-}" in
  check) check "$2" ;;
  collect) collect "$2" "$3" ;;
  *) fail "Usage: scripts/release.sh check TAG | collect FROM INTO" ;;
esac
