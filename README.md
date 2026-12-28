# P2P VPN (p2p-vpn)

A secure, private peer-to-peer mesh VPN written in Go using libp2p, Kademlia DHT, and OS-level TUN interfaces. It allows multiple endpoints to securely bridge their networks (IPv4 spaces) without requiring port forwarding, traversing NATs via bootstrap relays (rendezvous), and encrypting data using AES-256-GCM.

It is designed to connect distinct sites, such as Kubernetes clusters, using a decentralized mesh topology.

---

## Features

- **NAT Traversal & Hole Punching:** Uses libp2p relays and hole punching to establish direct peer-to-peer links.
- **Connection Gater Whitelist:** Optional transport-level filtering via Peer ID whitelist to instantly reject unauthorized connections without cryptographic/handshake delays.
- **Post-Quantum PKI Security:** Optional FIPS 204-compliant ML-DSA-87 (NIST Level 5) CA signature checking on handshakes to support zero-update dynamic scaling.
- **End-to-End Encryption:** Extra layer of AES-256-GCM encryption on the VPN tunnel payloads via a pre-shared `-datakey`.
- **Shared Subnet Mode (Option C):** Endpoints share a virtual IP space (e.g. `10.200.0.0/24`) and peer directly over it.
- **Automatic Routing Configuration:** Automatically runs system routing commands (`ip route` or `route`) when remote subnets are discovered or peers disconnect.
- **Robust Reconnections:** Tunnels are re-established automatically on disconnects.
- **Dry-Run Mode:** Runs a mock TUN interface to simulate and test packet I/O without requiring root permissions (`sudo`).

---

## Local dashboard and portable profiles

```sh
go build -o p2p-vpn ./cmd/p2p-vpn
./p2p-vpn -gui -gui-host 127.0.0.1 -gui-port 4040 -no-browser -data-dir /path/to/private/data
```

Keep the privileged management API on loopback. A server snapshots its storage
root when created. Profiles and identity files are private and replaced
atomically. Selecting/editing a saved profile changes the next connection;
connected status describes the running snapshot. A running profile cannot be
deleted.

New dashboard profiles are clients: no subnet advertisement and no assumed
identity path. Enable **Advertise Local Subnets** only for deliberate gateways.
Blank identity generation returns its resolved sandbox path and peer ID.
Route chips apply globally to a CIDR; clicking an exit-route chip cannot bypass
the separate **Allow Exit Node** consent. The dashboard uses a safe-area-aware
bottom navigation below 768px and keeps wide peer tables independently scrollable.

Embedded native shells acknowledge `connect`, `disconnect`, `import-profile`,
and `export-profile` through `window.P2PVpnNative.postMessage`; permission and
lifecycle errors restore the dashboard from status. Ordinary browsers use the
same HTTP API and file import/download controls without a native bridge.

Android's native import picker accepts arbitrary file MIME types because Android
does not register `.p2pvpn`; JSON structure and portable credentials are still
validated before import. Other platforms retain the extension filter.

`GET /api/profiles/export?id=...` downloads a `.p2pvpn` JSON profile containing
private credentials. Handle it like a private key. `POST /api/profiles/import`
validates portable inline credentials, assigns a new ID, and materializes a
local identity without accessing sender-supplied host paths. Allow-list paths
cannot be exported because this schema cannot carry their policy.

`POST /api/routes/select` accepts `profile_id`, `ignored_subnets`, and
`accept_exit_node`. Changes to the running profile reconcile live routes before
persisting; failure restores the previous policy and returns an error.
`/api/status` reports advertised and successfully accepted peer routes.

Linux subnet gateways log a warning when IPv4 forwarding is disabled or cannot
be checked in the VPN process's network namespace. The dashboard displays these
live local warnings from `/api/status.warnings`; enabling forwarding clears the
warning without reconnecting. VIP-only clients, dry runs, custom packet adapters,
and unsupported platforms do not receive a fabricated forwarding failure.

Subnet gateways can opt into Linux IPv4 SNAT with `-masquerade` (profile JSON
`masquerade`, or the gateway checkbox). It is off by default and does not enable
forwarding or permit traffic through a firewall. Use it only when the advertised
LAN lacks a return route; keep source-preserving FRR/Cilium deployments off.
See [gateway NAT scope and cleanup](docs/subnet_routing.md#optional-gateway-masquerading).

Peer status separates live `connection_type` (`direct`, `relayed`, `disconnected`)
from observed `hole_punch` state (`not_attempted`, `attempting`, `succeeded`,
`failed`). A failed hole punch can retain a working relay connection. These are
VPN transport diagnostics, not VXLAN/FRR/Cilium health checks; see the
[subnet routing guide](docs/subnet_routing.md#vxlan-frr-and-cilium-deployments).


Library callers use instance-owned `Server.Handler`; `Server.Start` binds
synchronously and serves asynchronously. `ConnectProfile(ctx, id)` and
`StartNode(ctx, profile, config)` take a VPN-session context, not a short-lived
HTTP-request context. Cancellation interrupts bootstrap dialing as well as
running traffic. Use `Wait` for listener completion and `Stop` for node, HTTP,
SSE, and sampler teardown. The server can restart after stop. Native adapters
register before the first connection.


## Security Configurations

The security options are fully optional and can be layered to suit different threat models:

| Configuration | Whitelist (`-allowed-peers`) | CA PKI (`-ca-key`) | Resulting Behavior |
| :--- | :--- | :--- | :--- |
| **Open Mode** | Disabled | Disabled | Open mesh. Connections accepted from anyone. (Data still encrypted end-to-end via `-datakey`). |
| **Instant Block Mode** | **Enabled** | Disabled | Nodes not in the whitelist file are blocked instantly at connection setup with zero delay. No CA required. |
| **Dynamic Private Mode** | Disabled | **Enabled** | Nodes connect dynamically without static whitelists. Enforces CA signatures with a 5s maximum timeout for unauthorized connections. |
| **Double-Layered Mode** | **Enabled** | **Enabled** | Unrecognized nodes are blocked instantly at the transport level, and whitelisted nodes must also present valid CA signatures to exchange traffic. |

---

## How to Build

### Using Nix (Recommended)
This project includes a Nix flake to natively build, cross-compile, and package the application:
- **Build the native binary** (for your current OS/architecture):
  ```bash
  nix build
  ```
  The binary will be available at `./result/bin/p2p-vpn`.
- **Cross-compile for Windows (amd64)**:
  ```bash
  nix build .#windows
  ```
  The executable will be available at `./result/bin/p2p-vpn-windows.exe`.
- **Build the vulnerability-free `scratch` Docker images** (via Go native cross-compiling):
  ```bash
  # AMD64 Image
  nix build .#docker-amd64
  # ARM64 Image
  nix build .#docker-arm64
  ```
  These generate loaded image tarballs at `./result` containing *only* the compiled static Go binary (zero OS vulnerabilities and small footprint of ~15MB).

### Standard Go Build (requires Go 1.25.5+)
Fetch and resolve dependencies:
```bash
go mod tidy
```
- **Local build**:
  ```bash
  go build -o p2p-vpn ./cmd/p2p-vpn
  ```
- **Multi-platform build** (using compile.sh):
  ```bash
  chmod +x compile.sh
  ./compile.sh
  ```
  This generates:
  - `p2p-vpn.darwin-arm64` (for Apple Silicon macOS)
  - `p2p-vpn.win-amd64.exe` (for 64-bit Windows)
  - `p2p-vpn.linux-amd64` (for 64-bit Linux)
  - `p2p-vpn.linux-arm64` (for 64-bit ARM Linux/Docker containers)

### Native Flutter clients

Use **Flutter 3.50.0 or newer**; the checked dependency resolution used its
bundled Dart 3.14.0. The application retains Dart `>=3.10.0 <4.0.0`.
The Linux plugin's current hook dependencies require the newer Flutter SDK.
`flutter_local_notifications` is 21.0.0 because the requested 17.x range
conflicts with the Linux plugin's `timezone` dependency. Flutter's extracted
Material widgets come from `material_ui`.

Generate the [mobile bindings](#native-mobile-runtime) before mobile builds.
Then, from `flutter/`:

```sh
flutter pub get
flutter analyze
# Run the build appropriate to this native host:
flutter build apk --debug
flutter build ios --no-codesign
flutter build macos --release
flutter build linux --release
flutter build windows --release
```

Android uses Gradle 9.5, AGP 9.3.1, Kotlin 2.4.20, Java 17, and core-library
desugaring. The pinned `share_plus` still requires Flutter's legacy Kotlin/DSL
compatibility switches; Flutter reports its future migration warning. They do
not bypass dependency or AAR-metadata validation.
The JNI runtime requires >=1.2.1: 1.2.0 rejects legacy class descriptors from
`path_provider_android`, breaking temporary-directory lookup during native
profile sharing. The application uses the upstream fix, not a patched pub cache.
Linux requires GTK/CMake/Ninja and **WPE WebKit/WPE Platform >=2.52**, not merely
WebKitGTK. Windows requires Visual Studio's C++/Windows SDK toolchain and the
system-wide WebView2 Evergreen Runtime. Apple builds require full Xcode.
Unsigned iOS output still needs matching App Group/Network Extension
provisioning before deployment.

The application lockfile preserves the requested WebView versions. Licensed
upstream sources in `third_party/` carry only these native-build corrections:

| Package | Local correction |
| --- | --- |
| `webview_flutter_linux 0.1.0-dev.2` | Skip the WPE Rust hook on non-Linux targets. |
| `flutter_inappwebview_android 1.1.3` | Use AGP 9's supported optimized ProGuard defaults. |
| `irondash_engine_context 0.5.5` | Inject Gradle `ExecOperations`; compile Android against API 36. |
| `file_picker 8.3.7` | Compile Android against API 36, as its lifecycle dependency requires. |

Build desktop distributions from the repository root with
`./scripts/build-desktop.sh`; set `FLUTTER_BIN=/absolute/path/to/flutter` when
the SDK is not on `PATH`. Output is `dist/<macos|linux|windows>-<arm64|amd64>/`,
containing the native shell, Go daemon, and service installer. The script
requires the target's native host; Go cross-builds do not produce a foreign
Flutter runner.

Install the trusted package's `install.sh` with `sudo` on macOS/Linux, or
`install-service.ps1` from an Administrator PowerShell on Windows:

| Host | Installed daemon | Private service data |
| --- | --- | --- |
| macOS | `/usr/local/bin/p2p-vpn` | `/Library/Application Support/p2p-vpn` |
| Linux | `/usr/local/libexec/p2p-vpn` | `/var/lib/p2p-vpn` |
| Windows | `%ProgramFiles%\p2p-vpn\p2p-vpn.exe` | `%ProgramData%\p2p-vpn` |

The unprivileged shell reuses the service at `http://127.0.0.1:4040/`; initial
installation is not elevation of an arbitrary selected executable. Linux uses
Polkit and the unit's TUN/network capabilities; Windows uses real SCM lifecycle
control, a signed OpenVPN TAP-Windows6 driver, and `tapctl.exe`. Missing TAP or
WebView2 prerequisites stop installation instead of downloading kernel code.
The Windows shell verifies effective executable/directory write, deletion, ACL,
and owner permissions before elevation; ordinary read/execute permissions are
not write access, and inheritance-only rules do not apply to the current path.
Local/ad-hoc packages are not authenticated publisher releases.

On macOS, route ownership normalizes Darwin's interface-name and `link#N`
gateway renderings to the same kernel interface index. A changed gateway or
interface remains foreign and is never deleted as an owned route.
Before capture, a real macOS TUN also acquires an interface-scoped physical
default for `IP_BOUND_IF` lookups. The original default is preserved; a matching
preexisting scope is reused without ownership. Only an unchanged, owned scope
is removed, after capture routes or the TUN have retired.

Closing hides the shell to its tray; **Quit leaves the service and VPN running**.
The tray offers current status, Connect/Disconnect, and Open Dashboard.
Service shutdown owns tunnel/route cleanup. Installing/upgrading the service
stops an existing service, so do not run its installer over a VPN you need to
keep active.

---

## How to Test

Unit tests run against the mock TUN interface (`MockTun`) and do not require root permissions or internet access:
```bash
go test -v ./...
```

When building via Nix, tests are automatically run inside the Nix build sandbox:
```bash
nix build .#p2p-vpn
```

### Linux gateway masquerading

Run the opt-in kernel-networking test without Kubernetes:

```sh
P2PVPN_TEST_ARTIFACTS="$PWD/.build/masquerade-evidence" \
  go test -tags=integration ./integration/frrcilium \
    -run '^TestGatewayMasquerade$' -count=1 -timeout=15m -v
```

Requires Go and Docker with a Linux engine; Helm, kubectl and kind are not needed.
The test builds the current source and creates isolated client, gateway, backend
and non-VPN source namespaces with bridge SNAT disabled. It proves the missing
return path with an original-source SYN capture, then checks HTTP/UDP source
translation only for VPN ingress. Graceful stop, reconnect and failed-startup
rollback must remove owned nftables rules while preserving a foreign table.
Owned containers, networks, volumes and the private test image are removed by
`t.Cleanup`, including on failure. No host forwarding setting is modified.

### FRR/BGP between two Cilium clusters

Run the opt-in, real-network Go integration test from the repository root:

```sh
P2PVPN_TEST_ARTIFACTS="$PWD/.build/frr-cilium-evidence" \
  go test -tags=integration ./integration/frrcilium \
    -run '^TestFRRCiliumOverVPN$' -count=1 -timeout=30m -v
```

Prerequisites: Go, Docker with a Linux engine, Helm, kubectl, internet access for
pinned dependencies/images, and capacity for two kind control planes with
Cilium and FRR. The test installs kind v0.30.0 into its temporary directory,
builds the current VPN source, and uses Kubernetes v1.33.4, Cilium 1.18.3 and
FRR 9.1.0. It is excluded from ordinary `go test ./...`.

The fixture derives from
[`libraryofalexandria/apps/p2p-vpn-bgp`](https://github.com/kevinpthorne/libraryofalexandria/tree/10ffe0ffd7b27464a05f68d219de7f5103878a68/apps/p2p-vpn-bgp).
It uses host-networked VPN/FRR gateway Pods so FRR programs each node's FIB;
ordinary workload Pods remain on Cilium. VXLAN VNI 42 runs over VPN virtual IPs.
VPN subnet advertisements stay empty, preventing them from bypassing BGP.
The co-located Cilium/FRR speakers use restricted loopback/VXLAN BGP listeners
and lab-only local-next-hop acceptance, not a production BGP security default.

Assertions cover Cilium-originated `/24` routes, local and cross-gateway BGP
sessions, remote kernel next hops, bidirectional HTTP/UDP with original source
IPs, DF/MTU boundaries, actual Cilium policy drops, and workload packets captured
inside VXLAN on the VPN TUN. Withdrawing BGP must break workload connectivity
while VPN VIP pings still work; restoring BGP must recover traffic.
This proves routed Pod connectivity, not ClusterMesh identity/service federation,
cross-cluster Service VIPs, WAN performance, or a non-host-network gateway design.

Go owns setup, bounded commands, deadline reserve, `t.Cleanup`, and checks that
owned Docker resources are gone. Kubeconfigs, credentials, Helm/Kubernetes caches,
and kind tooling are isolated in the test directory. Existing clusters, contexts,
containers and volumes are not pruned; shared dependency/image caches are retained.
Set `P2PVPN_TEST_ARTIFACTS` as above to retain sanitized logs, routes, probe results
and packet-capture text, including failure diagnostics collected before teardown.

To verify a separately checked-out gateway chart instead of the embedded fixture,
set `P2PVPN_TEST_GATEWAY_CHART` to its `apps/p2p-vpn-bgp` directory (relative paths
resolve from this repository root):

```sh
P2PVPN_TEST_GATEWAY_CHART="../libraryofalexandria/apps/p2p-vpn-bgp" \
P2PVPN_TEST_ARTIFACTS="$PWD/.build/gateway-chart-evidence" \
  go test -tags=integration ./integration/frrcilium \
    -run '^TestFRRCiliumOverVPN$' -count=1 -timeout=30m -v
```

That chart must support the managed loopback/VXLAN values used by the test.
The candidate creates its own local overlay; the harness does not create it on
the chart's behalf. Additional checks restart only the VPN container, then replace
the gateway Pod, requiring BGP and original-source HTTP/UDP to recover in both
directions. The chart must not wait for a remote peer before local readiness.


---

## Setup & Keys

Endpoints require the same **Data Key** for end-to-end AES-GCM encryption. If CA-based PKI is enabled, nodes must also be signed by the CA public key.

Library/native callers select a private storage root with `vpn.SetDataDir`;
the default is `$HOME/.config/p2p-vpn`. Relative identities and generated
credentials live beneath `keys/`, with private directories (`0700`) and secret
files (`0600`). Relative paths cannot escape that root. Explicit absolute key
paths remain available to local desktop callers.

Inline CA content overrides the CA path. An inline base64 libp2p private key
overrides hardware/disk identity and is persisted canonically; CLI identity
acquisition remains hardware-first. Dual-signature PEM is retained intact.
Native packet owners inject `CustomTun` using `ChannelTun` or a pollable
`FdTun`; mobile platforms require a custom adapter. Parent cancellation and
explicit `Node.Stop` both close resources and join owned workers.

### 1. Generate the Data Key (Required)
Endpoints must share the same data key (32-byte hex-encoded):
```bash
openssl rand -hex 32 > data.key
```

### 2. Generate the CA Key Pair (Optional PKI)
To use PKI, generate a post-quantum ML-DSA-87 CA key pair:
```bash
./p2p-vpn -mode ca-keygen
```
This writes `ca.pub` (CA Public Key) and `ca.key` (CA Private Key) to the current directory.

### 3. Sign a Node's Peer ID (Optional PKI)
For each node (relay or endpoint), sign its unique Peer ID using the CA private key. First, find the node's Peer ID by launching it or checking its identity file, then run:
```bash
./p2p-vpn -mode ca-sign -ca-key-priv ca.key -peer <node-peer-id>
```
This outputs and saves a PEM signature file named `<node-peer-id>.sig`.

---

## How to Run

### 1. Start the Relay Node
Run the relay on a public machine (e.g. VPS) with port 4001 open.

**Open Mode:**
```bash
./p2p-vpn -mode relay -port 4001 -cluster my-vpn-cluster
```

**Dynamic PKI Mode (Enforcing CA signatures):**
```bash
./p2p-vpn -mode relay \
          -port 4001 \
          -cluster my-vpn-cluster \
          -ca-key ca.pub \
          -node-sig <relay-peer-id>.sig
```
*Note the relay Multiaddr printed in the logs, e.g. `/ip4/1.2.3.4/tcp/4001/p2p/Qm...`*

### 2. Start Endpoints (using Dry-Run Mode)
To test the setup without root permissions:

**Endpoint A (Combined Mode):**
```bash
./p2p-vpn -mode endpoint \
          -cluster my-vpn-cluster \
          -datakey data.key \
          -relay "/ip4/1.2.3.4/tcp/4001/p2p/Qm..." \
          -tun-ip "10.200.0.1/24" \
          -advertise "10.100.1.0/24" \
          -ca-key ca.pub \
          -node-sig <epa-peer-id>.sig \
          -allowed-peers whitelist.txt \
          -dry-run
```

**Endpoint B (Combined Mode):**
```bash
./p2p-vpn -mode endpoint \
          -cluster my-vpn-cluster \
          -datakey data.key \
          -relay "/ip4/1.2.3.4/tcp/4001/p2p/Qm..." \
          -tun-ip "10.200.0.2/24" \
          -advertise "10.100.2.0/24" \
          -ca-key ca.pub \
          -node-sig <epb-peer-id>.sig \
          -allowed-peers whitelist.txt \
          -dry-run
```

### 3. Start Endpoints (Real VPN Mode - Requires Root)
To create actual TUN interfaces and configure the OS routes:

**Endpoint A:**
```bash
sudo ./p2p-vpn -mode endpoint \
               -cluster my-vpn-cluster \
               -datakey data.key \
               -relay "/ip4/1.2.3.4/tcp/4001/p2p/Qm..." \
               -tun-ip "10.200.0.1/24" \
               -advertise "10.100.1.0/24" \
               -ca-key ca.pub \
               -node-sig <epa-peer-id>.sig \
               -allowed-peers whitelist.txt
```

### 4. Start Endpoints (Docker Container)
Our Docker images are packaged using Nix from a pure `scratch` base. Run the container with the `NET_ADMIN` capability and TUN device access:
```bash
docker run --rm -it \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun:/dev/net/tun \
  -e P2P_VPN_MODE=endpoint \
  -e P2P_VPN_CLUSTER=my-vpn-cluster \
  -e P2P_VPN_TUN_IP=10.200.0.1/24 \
  -e P2P_VPN_RELAYS="/ip4/1.2.3.4/tcp/4001/p2p/Qm..." \
  ghcr.io/kevinpthorne/p2p-vpn:latest
```

### 5. Deploy on Kubernetes (using Helm)
We package and host the Helm chart as an OCI registry artifact on GHCR.

**Install the Helm Chart**:
```bash
helm install my-vpn oci://ghcr.io/kevinpthorne/charts/p2p-vpn --version 1.0.0 \
  --set mode=endpoint \
  --set cluster=my-vpn-cluster \
  --set tunIp=10.200.0.1/24 \
  --set relayMultiaddr="/ip4/1.2.3.4/tcp/4001/p2p/Qm..."
```

**Key Parameters in `values.yaml`**:
- `mode`: `endpoint` or `relay`.
- `secrets.create` / `existingSecret`: Options to feed key files (`data.key`, `identity.key`, `ca.pub`, `node.sig`, `whitelist.txt`) securely.
- `securityContext`: Automatically configured with `privileged: true` (or `NET_ADMIN` capabilities) to allow network interface setup.
- `tunVolume`: Mounts the host node's `/dev/net/tun` interface inside the container.

### 6. Deploy on NixOS (Declarative Flake)
This project exports a native NixOS module that runs the Go binary as a secure systemd service. For full details on how to integrate the flake and configure `services.p2p-vpn` declaratively in your `configuration.nix`, please see the [NixOS Deployment Guide](docs/nixos.md).

---

## Environment Variables

All parameters can be configured using environment variables (especially useful when running inside Kubernetes):

| Flag | Env Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-mode` | `P2P_VPN_MODE` | `endpoint` | Mode: `relay`, `endpoint`, `ca-keygen`, `ca-sign`, `ca-verify` |
| `-port` | `P2P_VPN_PORT` | `0` (random) | Listening port (4001 default for relay) |
| `-identity` | `P2P_VPN_IDENTITY` | `identity-<mode>.key` | Node identity key file path |
| `-cluster` | `P2P_VPN_CLUSTER` | `my-k8s-cluster` | Cluster/Rendezvous namespace ID |
| `-relays` | `P2P_VPN_RELAYS` | `""` | Comma-separated bootstrap relay multiaddrs |
| `-ext-dns` | `P2P_VPN_EXT_DNS` | `""` | External DNS name to advertise in logs |
| `-datakey` | `P2P_VPN_DATAKEY` | `""` | Path to the hex key file for GCM |
| `-tun-ip` | `P2P_VPN_TUN_IP` | `""` | Virtual subnet IP/CIDR for the TUN interface |
| `-advertise` | `P2P_VPN_ADVERTISE` | `""` | Comma-separated list of subnets to route |
| `-masquerade` | `P2P_VPN_MASQUERADE` | `false` | Opt-in native Linux SNAT from the VPN TUN toward advertised IPv4 subnets; does not enable forwarding |
| `-allowed-peers` | `P2P_VPN_ALLOWED_PEERS` | `""` | Path to file containing allowed Peer IDs (one per line) |
| `-ca-key` | `P2P_VPN_CA_KEY` | `""` | Path to PEM-encoded CA public key file |
| `-node-sig` | `P2P_VPN_NODE_SIG` | `""` | Path to PEM-encoded node signature file |
| `-dry-run` | `P2P_VPN_DRY_RUN` | `false` | Enable Mock TUN device for testing |
| `-data-dir` | `P2P_VPN_DATA_DIR` | `$HOME/.config/p2p-vpn` | Private profiles, credentials, and generated artifacts |
| `-no-browser` | — | `false` | Serve the dashboard without opening a browser |

---

## Native mobile runtime

Build actual gomobile artifacts with Go 1.25.5, an installed Android SDK/NDK
and JDK (Android), or full Xcode device/simulator SDKs (iOS):

```sh
./scripts/build-mobile.sh android
./scripts/build-mobile.sh ios
```

Android requires configured `ANDROID_HOME`, `ANDROID_NDK_HOME`, and `JAVA_HOME`.
The builder pins gomobile/gobind revision
`5b9ecdfb87210bc4c45123627d02792d319d9319`, keeps tools under `.build/mobile/`,
and enables its required `gotypesalias=0` generator setting. Outputs are
`flutter/android/app/libs/p2pvpn.aar` (API 24 minimum) and
`flutter/ios/Frameworks/P2pvpn.xcframework` (iOS 15 minimum).

Android's process-scoped `EngineHolder` retains the management engine;
`P2pVpnService` owns each native TUN/node session, never the Activity.
VPN consent precedes startup. Android 13+ notification permission is requested
separately; denying notifications does not revoke VPN consent. With permission,
the foreground notification displays profile/IP. `LinkProperties` supplies the
physical network's DNS endpoints to the protected Go resolver; network changes
update them without exempting or binding the entire process. TCP, QUIC, and
resolver sockets must pass `VpnService.protect`.
Route changes rebuild the OS interface and replace the stable adapter's FD
without replacing the node or peer identity. Revocation cancels pending startup
and stops the tunnel. Disconnect acknowledges only after service retirement,
allowing an immediate subsequent connection.

On iOS, Runner owns profile storage and the loopback management listener;
PacketTunnelExtension alone owns packets and the runtime node. Provider
configuration pins immutable snapshot bytes by SHA-256. Runtime credentials
are materialized in a unique session directory, never over shared credentials.
Version-1 correlated IPC provides status, exact-session route selection, and
bounded sequenced logs. Direct mobile HTTP connect/disconnect returns 409:
native permission and OS provider/service lifecycle are mandatory.
Provider stop cancels Go startup independently of its serial lifecycle queue
and releases pending settings callbacks. Late settings completions cannot
commit into a retired generation; full provider-engine disposal closes packet
readers and prevents a racing startup from reopening the stopped session.

Both native paths tunnel IPv4 only. Apple device deployment requires matching
signing/provisioning for `com.p2pvpn.app` and
`com.p2pvpn.app.PacketTunnelExtension`, App Group `group.com.p2pvpn.app`, and
Network Extension `packet-tunnel-provider` entitlements. Android release builds
require a private release keystore configured through `android/key.properties`.
Unsigned builds and host packet fixtures do not establish device permission,
background survival, or exit-routing proof.

## Android binding compatibility

`scripts/build-mobile.sh android` uses the pinned Go 1.25.5/libp2p 0.45.0
dependencies and Android API 24 minimum. The local source replacements under
`third_party/` retain anet 0.0.5, Pion transport 2.2.10/3.0.7, and mDNS 2.0.7
implementations and their licenses. Only the Android interface/scope handling
and its socket consumers are patched.

Android 11+ blocks `RTM_GETLINK` for application UIDs. Interface enumeration
therefore retains anet's permitted `RTM_GETADDR` and public interface ioctls.
Named IPv6 scopes are resolved with `SIOCGIFINDEX` before Go socket operations
and x/net multicast writes; the kernel receives the real numeric interface
index. This replaces private Go/x/net zone-cache mutation, not IPv6 multicast
functionality. Unknown interface scopes fail explicitly. Other platforms keep
standard-library socket types and behavior. Do not bypass linker enforcement
with `-checklinkname=0`.

The protected QUIC reuse manager also rejects a failed route-cache constructor
instead of retaining a selector with a nil router. On restricted Android UIDs,
libp2p can then reuse its protected wildcard UDP listener without a route cache;
outgoing QUIC must not dereference unavailable netlink state.

After dependency changes, build the actual AAR and Android application, and run
`go test github.com/wlynxg/anet github.com/pion/transport/v2/stdnet github.com/pion/transport/v3/stdnet github.com/pion/mdns/v2`
from the repository root. Android-device validation must additionally exercise
named scoped IPv6 UDP and mDNS multicast on a real enabled interface, since a
host build cannot prove Android's interface permissions or multicast routing.

## Known Issues & Limitations

### UDP Subnet Routing Source IP Mismatch
When routing UDP traffic targeting the VPN host/pod itself via its physical IP address (e.g. `iperf3 -c <physical-ip> -u`), the client receives reply packets with the virtual VPN IP as the source address instead of the physical IP due to the wildcard socket bind. This causes the client to reject the packets.

For a detailed explanation and `iptables` / Kubernetes workaround configurations, see the [Subnet Routing Guide](docs/subnet_routing.md).


