#!/usr/bin/env bash
set -euo pipefail

# Native Flutter runners must be built on their own desktop OS.
ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
FLUTTER_BIN=${FLUTTER_BIN:-flutter}
fail() { printf 'build-desktop: %s\n' "$*" >&2; exit 1; }
command -v go >/dev/null 2>&1 || fail 'Install Go 1.25.5 or newer.'
command -v "$FLUTTER_BIN" >/dev/null 2>&1 || fail 'Install Flutter and set FLUTTER_BIN to its executable.'

case "$(uname -s)" in
  Darwin) os=macos; goos=darwin ;;
  Linux) os=linux; goos=linux ;;
  MINGW*|MSYS*|CYGWIN*) os=windows; goos=windows ;;
  *) fail 'Only native macOS, Linux, and Windows (Git Bash/MSYS) hosts are supported.' ;;
esac
arch=$(go env GOHOSTARCH)
case "$arch" in
  amd64) flutter_arch=x64 ;;
  arm64) flutter_arch=arm64 ;;
  *) fail "Unsupported desktop host architecture: $arch" ;;
esac
[[ $(go env GOHOSTOS) == "$goos" ]] || fail 'Use a native Go toolchain for this desktop host.'
[[ $# == 0 ]] || fail 'No cross-build targets are accepted; run this script on the target desktop OS.'

case "$os" in
  macos)
    command -v xcodebuild >/dev/null 2>&1 || fail 'Install full Xcode and select it with xcode-select.'
    ;;
  linux)
    printf '%s\n' 'Linux runner requires Flutter GTK/CMake/Ninja tooling and pkg-config modules wpe-webkit-2.0 >=2.52 and wpe-platform-2.0 >=2.52 (not just WebKitGTK).'
    ;;
  windows)
    printf '%s\n' 'Windows runner requires Visual Studio Desktop development with C++, Windows SDK, and WebView2 Runtime.'
    ;;
esac

mkdir -p "$ROOT/dist"
staging=$(mktemp -d "$ROOT/dist/.${os}-${arch}.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
exe=p2p-vpn
[[ "$os" != windows ]] || exe=p2p-vpn.exe
(
  cd "$ROOT"
  GOOS="$goos" GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -o "$staging/$exe" ./cmd/p2p-vpn
)
(
  cd "$ROOT/flutter"
  # Resolve the committed application dependencies with the selected SDK.
  "$FLUTTER_BIN" pub get
  if [[ "$os" == macos ]]; then
    "$FLUTTER_BIN" build macos --release
  else
    "$FLUTTER_BIN" build "$os" --release --target-platform "${goos}-${flutter_arch}"
  fi
)

case "$os" in
  macos)
    shopt -s nullglob
    apps=("$ROOT/flutter/build/macos/Build/Products/Release/"*.app)
    [[ ${#apps[@]} == 1 ]] || fail 'Expected exactly one release macOS application bundle.'
    # Preserve framework symlinks, embedded resources, and bundle metadata.
    ditto "${apps[0]}" "$staging/$(basename -- "${apps[0]}")"
    ;;
  linux)
    bundle="$ROOT/flutter/build/linux/$flutter_arch/release/bundle"
    [[ -x "$bundle/p2p_vpn_client" ]] || fail "Flutter runner missing from $bundle"
    cp -a "$bundle/." "$staging/"
    ;;
  windows)
    bundle="$ROOT/flutter/build/windows/$flutter_arch/runner/Release"
    [[ -f "$bundle/p2p_vpn_client.exe" ]] || fail "Flutter runner missing from $bundle"
    cp -a "$bundle/." "$staging/"
    ;;
esac
installers="$ROOT/deploy/desktop/$os"
[[ -d "$installers" ]] || fail "Service installer directory missing: $installers"
cp -a "$installers/." "$staging/"
output="$ROOT/dist/$os-$arch"
rm -rf -- "$output"
mv -- "$staging" "$output"
trap - EXIT
printf 'Desktop bundle: %s\n' "$output"
printf '%s\n' 'Run its service installer with administrator authorization before opening the unprivileged Flutter shell.'
