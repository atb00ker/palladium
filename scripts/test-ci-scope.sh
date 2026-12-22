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
    printf 'Expected rust and markdown flags %s, got %s\n' "$3" "$actual" >&2
    exit 1
  fi
}

mkdir -p apps/ctl packages/domain palladium
touch README.md
commit
base=$(git rev-parse HEAD)
full='true true'
expect workflow_dispatch "$base" "$full"
expect push invalid "$full"
expect pull_request "$base" "$full"
touch apps/ctl/main.rs
commit
expect pull_request "$base" 'true false'
git mv apps/ctl/main.rs packages/domain/lib.rs
commit
expect push HEAD "$full"
expect push "$(git rev-parse HEAD^)" 'true false'
touch palladium/ui.py
commit
expect push "$(git rev-parse HEAD^)" 'true false'
touch 'new notes.md'
commit
expect push "$(git rev-parse HEAD^)" 'false true'
touch Cargo.lock
commit
expect push "$(git rev-parse HEAD^)" 'true false'
touch unknown
commit
expect push "$(git rev-parse HEAD^)" "$full"
