#!/usr/bin/env bash
# Builds target/packages/palladium-VERSION-1.x86_64.rpm and the palladium-helper package from a
# finished release build.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

version="$1"
rpmbuild -bb --quiet \
  --define "_topdir $PWD/target/packages/rpm" \
  --define "_rpmdir $PWD/target/packages" \
  --define "_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
  --define "checkout $PWD" \
  --define "package_version $version" \
  apps/dap/packaging/palladium.spec
