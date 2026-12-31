#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/ci-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init -q
git config user.name 'Scope test'
git config user.email 'scope@example.test'
git config commit.gpgsign false

commit() {
  git add -A
  git commit -qm fixture
}
expect() {
  local actual
  actual=$(bash "$script" "$1" "$2" | cut -d= -f2 | paste -sd ' ')
  if [[ "$actual" != "$3" ]]; then
    printf 'Expected Rust, web, Markdown and Go flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/ctl apps/web/tests/fixtures packages/domain packages/firewall-android spec/firewall
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/ctl/main.rs
commit
expect pull_request "$base" 'true false false false'
git mv apps/ctl/main.rs packages/domain/lib.rs
commit
expect push HEAD "$full"
expect push "$(git rev-parse HEAD^)" 'true false false false'
for app in rootful rootless inventory; do
  mkdir -p "apps/$app/src/linux"
  touch "apps/$app/src/linux/fixture.rs" "apps/$app/Cargo.toml"
  commit
  expect pull_request "$(git rev-parse HEAD^)" 'true false false false'
done
touch apps/web/index.tsx
commit
expect push "$(git rev-parse HEAD^)" 'false true false false'
touch apps/web/tests/fixtures/rules.json
commit
expect push "$(git rev-parse HEAD^)" 'true true false false'
touch 'new notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false false true false'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false false false'
touch packages/firewall-android/engine.go
commit
expect push "$(git rev-parse HEAD^)" 'false false false true'
git mv packages/firewall-android/engine.go packages/domain/engine.go
commit
expect push "$(git rev-parse HEAD^)" 'true false false true'
touch spec/firewall/vectors.json
commit
expect push "$(git rev-parse HEAD^)" 'true false false true'
git rm -q spec/firewall/vectors.json
commit
expect push "$(git rev-parse HEAD^)" 'true false false true'
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"
