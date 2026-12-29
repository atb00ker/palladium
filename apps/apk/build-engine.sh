#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
output=${1:?usage: build-engine.sh /absolute/path/firewall.aar}
mkdir -p "$(dirname "$output")"
bin="$(dirname "$output")/tools"
GOBIN="$bin" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
PATH="$bin:$PATH" "$bin/gomobile" bind \
  -target android/arm,android/arm64,android/386,android/amd64 -androidapi 29 \
  -javapkg io.github.atb00ker.palladium \
  -o "$output" ./mobileengine
