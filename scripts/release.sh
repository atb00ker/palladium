#!/usr/bin/env bash
# What a release consists of. The workflows use it, and it changes nothing on GitHub.
#   release.sh check TAG           Fails unless every version file and the tag agree
#   release.sh collect FROM INTO   Checks the built packages in FROM and puts the release into INTO
#   release.sh verify-draft TAG COMMIT MANIFEST   Rechecks the current tag and the built files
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
  for file in package.json apps/web/package.json apps/dca/package.json apps/dca/tauri.conf.json; do
    [[ "$(jq -r .version "$file")" == "$version" ]] || fail "$file has another version than Cargo.toml."
  done
}

verify_draft() {
  local tag="$1" commit="$2" manifest="$3" object type sha
  check "$tag"
  jq -e --arg commit "$commit" --arg version "$version" \
    '.commit == $commit and .version == $version' "$manifest" >/dev/null \
    || fail 'The release manifest does not match the workflow commit and version.'

  object="$(gh api "repos/${GH_REPO:?Set GH_REPO to the release repository}/git/ref/tags/$tag")" \
    || fail "Could not resolve the current tag $tag."
  while true; do
    type="$(jq -er '.object.type' <<<"$object")" || fail "Could not identify the target of $tag."
    sha="$(jq -er '.object.sha' <<<"$object")" || fail "Could not read the target of $tag."
    case "$type" in
      commit) break ;;
      tag) object="$(gh api "repos/$GH_REPO/git/tags/$sha")" || fail "Could not read the annotated tag $tag." ;;
      *) fail "The tag $tag does not name a commit." ;;
    esac
  done
  [[ "$sha" == "$commit" ]] || fail "The tag $tag now names $sha. The release was built from $commit."
}

# The native dependency summaries mirror apps/dca/packaging/deb.sh and palladium.spec.
files() {
  local deb_helper="AppArmor 3.0 or later, pkexec, nftables, iproute2, passwd, acl"
  local rpm_helper="pkexec, nftables, iproute or iproute2, shadow-utils or shadow, acl"
  cat <<EOF
palladium_${version}_amd64.deb|deb|window, helper, palladiumctl|glibc 2.39 or later, GTK 3, WebKitGTK 4.1, $deb_helper
palladium-$version-1.x86_64.rpm|rpm|window, helper, palladiumctl|glibc 2.39 or later, GTK 3, WebKitGTK 4.1, $rpm_helper
palladium-$version-x86_64.AppImage|appimage|window|glibc 2.35, the helper to change rules
palladium-$version-x86_64.flatpak|flatpak|window|Flatpak, the helper to see and change rules
palladium-helper_${version}_amd64.deb|deb|helper, palladiumctl|$deb_helper
palladium-helper-$version-1.x86_64.rpm|rpm|helper, palladiumctl|$rpm_helper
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
  verify-draft) verify_draft "$2" "$3" "$4" ;;
  *) fail "Usage: scripts/release.sh check TAG | collect FROM INTO | verify-draft TAG COMMIT MANIFEST" ;;
esac
