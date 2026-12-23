#!/usr/bin/env bash
# Refreshes the repositories of an openSUSE container. The openSUSE servers sometimes refuse or
# hold back one file for a while. A mirror has the same packages, and zypper checks its signature.
set -euo pipefail

if ! timeout 90 zypper --quiet --non-interactive refresh; then
  zypper --quiet --non-interactive modifyrepo --disable --all
  zypper --quiet --non-interactive addrepo https://ftp.gwdg.de/pub/opensuse/tumbleweed/repo/oss mirror
  zypper --quiet --non-interactive refresh
fi
