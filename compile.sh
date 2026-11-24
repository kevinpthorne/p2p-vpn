#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"

# Portable daemon outputs; native Flutter bundles use scripts/build-desktop.sh.
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o p2p-vpn.darwin-arm64 ./cmd/p2p-vpn
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o p2p-vpn.win-amd64.exe ./cmd/p2p-vpn
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o p2p-vpn.linux-amd64 ./cmd/p2p-vpn
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o p2p-vpn.linux-arm64 ./cmd/p2p-vpn