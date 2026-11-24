#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-}"
REVISION=5b9ecdfb87210bc4c45123627d02792d319d9319
BUILD_DIR="${P2P_VPN_BUILD_DIR:-$ROOT/.build/mobile}"
TOOLS="$BUILD_DIR/tools"
fail() { printf 'build-mobile: %s\n' "$*" >&2; exit 1; }
command -v go >/dev/null || fail 'Install Go 1.25.5 or newer.'
case "$TARGET" in
  android)
    : "${ANDROID_HOME:=${ANDROID_SDK_ROOT:-}}"
    [[ -n "$ANDROID_HOME" && -d "$ANDROID_HOME/platforms" ]] || fail 'Set ANDROID_HOME to an installed Android SDK (API 24 minimum).'
    [[ -n "${ANDROID_NDK_HOME:-}" && -f "$ANDROID_NDK_HOME/source.properties" ]] || fail 'Set ANDROID_NDK_HOME to an installed Android NDK.'
    [[ -s "$ANDROID_HOME/licenses/android-sdk-license" ]] || fail 'Accept Android SDK licenses interactively with sdkmanager --licenses.'
    if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
    command -v javac >/dev/null || fail 'Install a JDK (17 recommended), and configure JAVA_HOME/PATH.'
    export ANDROID_HOME ANDROID_NDK_HOME
    OUTPUT="$ROOT/flutter/android/app/libs/p2pvpn.aar"
    ;;
  ios)
    [[ "$(uname -s)" == Darwin ]] || fail 'iOS bindings require a native macOS host with full Xcode.'
    command -v xcodebuild >/dev/null || fail 'Install full Xcode and select it with xcode-select.'
    xcrun --sdk iphoneos --show-sdk-path >/dev/null || fail 'Install the Xcode iOS device SDK and accept the Xcode license.'
    xcrun --sdk iphonesimulator --show-sdk-path >/dev/null || fail 'Install the Xcode iOS simulator SDK.'
    OUTPUT="$ROOT/flutter/ios/Frameworks/P2pvpn.xcframework"
    ;;
  *) fail 'Usage: scripts/build-mobile.sh android|ios' ;;
esac
mkdir -p "$TOOLS" "$(dirname "$OUTPUT")"
export GODEBUG="${GODEBUG:+$GODEBUG,}gotypesalias=0"
export PATH="$TOOLS:$PATH"
if [[ ! -x "$TOOLS/gomobile" || ! -x "$TOOLS/gobind" || ! -f "$TOOLS/revision-$REVISION" ]]; then
  GOBIN="$TOOLS" go install "golang.org/x/mobile/cmd/gomobile@$REVISION"
  GOBIN="$TOOLS" go install "golang.org/x/mobile/cmd/gobind@$REVISION"
  touch "$TOOLS/revision-$REVISION"
fi
# Go tool directives pin generator imports for both root and generated modules.
# gomobile creates its own temporary go.mod; forwarding -modfile would override it.
export GOMODCACHE="$(go env GOMODCACHE)"
export GOPATH="$BUILD_DIR/gopath:$(go env GOPATH)"
if [[ ! -d "$BUILD_DIR/gopath/pkg/gomobile" ]]; then
  gomobile init
fi
cd "$ROOT"
if [[ "$TARGET" == android ]]; then
  gomobile bind -target=android -androidapi=24 -o "$OUTPUT" ./pkg/mobile
else
  gomobile bind -target=ios,iossimulator -iosversion=15.0 -o "$OUTPUT" ./pkg/mobile
fi
printf 'Native bindings: %s\n' "$OUTPUT"
