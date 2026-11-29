#!/usr/bin/env bash
# Builds the desktop app and CLI for one platform and packages them in dist/.
#
#   scripts/build-gui.sh <wails-platform> [version] [extra-build-tags]
#
#   scripts/build-gui.sh linux/amd64      v1.1.0 webkit2_41
#   scripts/build-gui.sh windows/amd64    v1.1.0
#   scripts/build-gui.sh darwin/universal v1.1.0
#
# Needs Go, Node and the Wails CLI (make install-wails). Windows builds work
# natively or cross-compiled from Linux; macOS builds need macOS. Used by
# `make build-gui-<platform>` and the GitHub release workflow.
set -euo pipefail

platform="${1:?usage: $0 <linux/amd64|windows/amd64|darwin/universal|darwin/arm64> [version] [tags]}"
version="${2:-$(cat VERSION 2>/dev/null || echo dev)}"
tags="${3:-}"
ldflags="-s -w -X github.com/loudmumble/pry/internal/config.Version=${version}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

wails_bin="$(command -v wails || true)"
[ -n "$wails_bin" ] || wails_bin="$(go env GOPATH)/bin/wails"
[ -x "$wails_bin" ] || { echo "wails CLI not found: run 'make install-wails'" >&2; exit 1; }

os="${platform%%/*}"
arch="${platform##*/}"
mkdir -p dist build

tag_args=()
[ -n "$tags" ] && tag_args=(-tags "$tags")

( cd gui && "$wails_bin" build -clean -platform "$platform" ${tag_args[@]+"${tag_args[@]}"} -ldflags "$ldflags" )

case "$os" in
  linux)
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -ldflags "$ldflags" -o build/pry .
    stage="$(mktemp -d)"
    cp gui/build/bin/pry-gui build/pry pry-gui.desktop README.md LICENSE "$stage/"
    tar -czf "dist/pry-${version}-linux-${arch}.tar.gz" -C "$stage" .
    rm -rf "$stage"
    ;;
  windows)
    CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build -ldflags "$ldflags" -o build/pry.exe .
    stage="$(mktemp -d)"
    cp gui/build/bin/pry-gui.exe build/pry.exe README.md LICENSE "$stage/"
    if command -v zip >/dev/null 2>&1; then
      ( cd "$stage" && zip -q -r "$root/dist/pry-${version}-windows-${arch}.zip" . )
    else
      # Windows runners have PowerShell rather than zip.
      powershell -NoProfile -Command "Compress-Archive -Path '$(cygpath -w "$stage")\\*' -DestinationPath '$(cygpath -w "$root/dist/pry-${version}-windows-${arch}.zip")'"
    fi
    rm -rf "$stage"
    ;;
  darwin)
    cli_arch="$arch"; [ "$arch" = universal ] && cli_arch=arm64
    CGO_ENABLED=0 GOOS=darwin GOARCH="$cli_arch" go build -ldflags "$ldflags" -o "dist/pry-${version}-macos-${cli_arch}-cli" .
    ditto -c -k --keepParent gui/build/bin/pry-gui.app "dist/pry-${version}-macos-${arch}.zip"
    ;;
  *)
    echo "unsupported platform: $platform" >&2; exit 1 ;;
esac

echo "Packaged:"; ls -1 dist
