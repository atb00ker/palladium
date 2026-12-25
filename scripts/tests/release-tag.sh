#!/usr/bin/env bash
# Exercise the exact pre-draft guard without reaching GitHub or creating a release.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
export GH_REPO=palladium-test/release
export PATH="$fixture:$PATH"
export TEST_TAG_COMMIT=1111111111111111111111111111111111111111
other=2222222222222222222222222222222222222222
version="$(jq -er .version package.json)"
tag="v$version"
manifest="$fixture/manifest.json"
jq -n --arg version "$version" --arg commit "$TEST_TAG_COMMIT" '{version: $version, commit: $commit}' >"$manifest"

cat >"$fixture/gh" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ "$1" == api ]]
case "$2" in
  repos/palladium-test/release/git/ref/tags/v*)
    if [[ "${ANNOTATED_TAG:-false}" == true ]]; then
      echo '{"object":{"type":"tag","sha":"3333333333333333333333333333333333333333"}}'
    else
      printf '{"object":{"type":"commit","sha":"%s"}}\n' "$TEST_TAG_COMMIT"
    fi
    ;;
  repos/palladium-test/release/git/tags/3333333333333333333333333333333333333333)
    printf '{"object":{"type":"commit","sha":"%s"}}\n' "$TEST_TAG_COMMIT"
    ;;
  *) exit 2 ;;
esac
EOF
chmod 755 "$fixture/gh"

bash scripts/release.sh verify-draft "$tag" "$TEST_TAG_COMMIT" "$manifest"
ANNOTATED_TAG=true bash scripts/release.sh verify-draft "$tag" "$TEST_TAG_COMMIT" "$manifest"
if TEST_TAG_COMMIT="$other" ANNOTATED_TAG=true bash scripts/release.sh verify-draft "$tag" "$TEST_TAG_COMMIT" "$manifest" >"$fixture/moved.log" 2>&1; then
  echo 'The draft guard accepted a moved tag.' >&2
  exit 1
fi
grep -q "now names $other" "$fixture/moved.log"
if bash scripts/release.sh verify-draft "$tag" "$other" "$manifest" >"$fixture/manifest.log" 2>&1; then
  echo 'The draft guard accepted a mismatched manifest.' >&2
  exit 1
fi
grep -q 'manifest does not match' "$fixture/manifest.log"
echo 'Release tag checks passed.'
