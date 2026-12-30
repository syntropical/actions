#!/usr/bin/env bash
# Put a pinned cosign (and cosign-retry) on PATH, reusing the runner's tool cache when it has one.
#
# Every job on a persistent runner can write to the tool cache, so what is in it is
# untrusted. The job takes its own copy and checksums THAT, on every run; only a copy
# that matches the pin reaches PATH.
#
# To upgrade: change VERSION and both checksums together, from the release's
# cosign_checksums.txt.
set -euo pipefail

VERSION=v2.5.2
case "${RUNNER_OS}/${RUNNER_ARCH}" in
  Linux/X64)
    asset=cosign-linux-amd64
    sha256=bcfeae05557a9f313ee4392d2f335d0ff69ebbfd232019e3736fb04999fe1734 ;;
  Linux/ARM64)
    asset=cosign-linux-arm64
    sha256=2cbcea1873ad76274c3f241ef175d204654e3aac3e73e6ec4504e5227015cb0a ;;
  *)
    echo "::error title=install-cosign::no pinned cosign for ${RUNNER_OS}/${RUNNER_ARCH}"
    exit 1 ;;
esac

dir=$(mktemp -d "${RUNNER_TEMP}/cosign.XXXXXX")
bin="${dir}/cosign"
cached="${RUNNER_TOOL_CACHE:+${RUNNER_TOOL_CACHE}/cosign/${VERSION}/${asset}}"

matches_pin() { [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$sha256" ]; }

# Best effort: a job that cannot write the cache still signs, it just downloads.
store() {
  local tmp
  mkdir -p "$(dirname "$cached")" 2>/dev/null || return 1
  tmp=$(mktemp "${cached}.XXXXXX" 2>/dev/null) || return 1
  # Renamed into place, so a job reading at the same moment never sees half a file.
  if cp "$bin" "$tmp" && mv -f "$tmp" "$cached"; then return 0; fi
  rm -f "$tmp"
  return 1
}

source=download
if [ -n "$cached" ] && [ -f "$cached" ] && cp "$cached" "$bin"; then
  if matches_pin "$bin"; then
    source=cache
  else
    echo "::warning title=install-cosign::the cached cosign does not match the pinned checksum; downloading it again"
  fi
fi

if [ "$source" = download ]; then
  curl -fsSL --retry 3 --connect-timeout 20 \
    "https://github.com/sigstore/cosign/releases/download/${VERSION}/${asset}" -o "$bin"
  if ! matches_pin "$bin"; then
    rm -f "$bin"
    echo "::error title=install-cosign::downloaded cosign ${VERSION} does not match the pinned checksum"
    exit 1
  fi
  if [ -n "$cached" ] && ! store; then
    echo "::notice title=install-cosign::could not keep a copy in the tool cache"
  fi
fi

chmod 0755 "$bin"
install -m 0755 "$(dirname "${BASH_SOURCE[0]}")/cosign-retry" "${dir}/cosign-retry"
echo "$dir" >> "$GITHUB_PATH"
echo "cosign ${VERSION} from ${source}, checksum verified"
