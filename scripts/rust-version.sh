#!/usr/bin/env bash
# The toolchain in the workspace is also the compiler used by the workflows.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' rust-toolchain.toml)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo 'Pin an exact Rust version in rust-toolchain.toml.' >&2
  exit 1
}
printf '%s\n' "$version"
