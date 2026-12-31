#!/usr/bin/env bash
# Only skip checks for positively identified paths. Include both sides of renames.
set -eu

classify() (
  case "$1" in
    push|pull_request) ;;
    *) return 1 ;;
  esac
  [[ "$2" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || return 1
  git merge-base --is-ancestor "$2" HEAD 2>/dev/null || return 1

  paths=$(mktemp) || return 1
  trap 'rm -f -- "$paths"' EXIT
  git diff --no-renames --name-only -z "$2" HEAD -- > "$paths" || return 1
  [[ -s "$paths" ]] || return 1
  rust=false web=false markdown=false go=false
  while IFS= read -r -d '' path; do
    case "$path" in
      *.md) markdown=true ;;
      apps/web/tests/fixtures/*) rust=true web=true ;;
      apps/web/*) web=true ;;
      packages/firewall-android/*) go=true ;;
      spec/firewall/*) rust=true go=true ;;
      apps/dca/package.json) rust=true web=true ;;
      apps/rootful/*.rs|apps/rootful/Cargo.toml|apps/rootless/*.rs|apps/rootless/Cargo.toml|\
      apps/inventory/*.rs|apps/inventory/Cargo.toml) rust=true ;;
      apps/ctl/*|apps/dca/*|apps/firewall/*|apps/helper/*|apps/host/*|packages/*|scripts/tests/*|\
      Cargo.lock|Cargo.toml|rust-toolchain.toml|rustfmt.toml|Makefile)
        rust=true ;;
      *) return 1 ;;
    esac
  done < "$paths"
  printf 'rust=%s\nweb=%s\nmarkdown=%s\ngo=%s\n' "$rust" "$web" "$markdown" "$go"
)

classify "${1-}" "${2-}" || printf 'rust=true\nweb=true\nmarkdown=true\ngo=true\n'
