# Subnet Routing & UDP Source IP Mismatch Guide

When bridging physical subnets over a peer-to-peer VPN, you may encounter an issue where UDP traffic targeting the VPN host/pod itself fails with a `Resource temporarily unavailable` error (e.g. in `iperf3 -u`), while TCP traffic and UDP traffic to *other* hosts in the subnet work fine.

This guide explains the root cause of this behavior and how to resolve it.

## Client route policy

An endpoint with empty `Advertise` announces only its mesh virtual IP. Remote
IPv4 advertisements are canonicalized once; invalid/IPv6 advertisements remain
visible but are not working routes. Exact virtual IPs win over subnet routes;
subnet forwarding uses longest-prefix match with deterministic peer selection.

Clients reject `0.0.0.0/0` until `AcceptExitNode` is enabled. `IgnoredSubnets`
matches canonical CIDRs exactly, globally across advertisers. Shared routes are
installed once and removed after their last owner leaves. Failed installation
does not enable forwarding; failed removal retains cleanup ownership.

Desktop exit capture uses `0.0.0.0/1` and `128.0.0.0/1`, preserving the physical
default. Only routes owned by this process are removed. Physical underlay
selection happens before TUN setup; TCP listeners/dials, QUIC, and DNS use
protected sockets. Exit activation fails if the selected underlay is unusable;
reconnect selects a new underlay. No automatic network handover is performed.

Forwarding, firewall permission, and upstream return routes remain administrator
responsibilities. The VPN leaves NAT unchanged unless masquerading is explicitly
enabled.

## Gateway and transport diagnostics

A Linux endpoint advertising IPv4 subnets checks
`/proc/sys/net/ipv4/ip_forward` in its own network namespace. A disabled setting
or an unreadable/invalid value produces a startup warning and a live
`/api/status.warnings` entry. The dashboard displays the warning and clears it
after an administrator corrects the setting; the VPN does not change it.
VIP-only clients, dry runs and custom adapters skip this host prerequisite
check. Unsupported operating systems do not report a fabricated Linux failure.

The check is local, not a probe of remote gateways or end-to-end forwarding.
Global forwarding being disabled warns about routed transit, not host-local
traffic, VXLAN UDP termination or Layer-2 bridging. Per-interface forwarding,
Cilium's datapath and firewall/return-path configuration still require separate
inspection. An empty warning list is not proof of gateway or cluster health.

Each peer's `connection_type` reports its current transport independently from
the `hole_punch` result. The latter comes from libp2p DCUtR events, not log
parsing or an assumption that every relayed connection failed a hole punch.
Failed preliminary direct dials are not classified as hole-punch failures.
The UI shows observed failures and their errors while a relay can remain
connected; a current direct connection takes precedence. Failure state is
cleared when the final peer connection closes or the node stops.

## Optional gateway masquerading

For a simple LAN whose hosts have no route back to VPN client addresses, enable
`-masquerade` / `P2P_VPN_MASQUERADE=true` on the advertising Linux gateway.
The dashboard gateway checkbox and profile JSON `"masquerade": true` select the
same setting; changes to a running profile apply on reconnect. The NixOS option
is `services.p2p-vpn.masquerade`; this repository's Helm value is `masquerade`.
All default to false.

The gateway installs one native IPv4 nftables MASQUERADE rule per canonical
advertised CIDR. A packet must enter the actual VPN TUN, leave a different
interface, and target an advertised destination. The routing table chooses the
egress interface and its source address. Locally originated underlay connections,
non-TUN ingress and host-local input are not masqueraded by these rules.
Forwarded sources need not belong to the mesh VIP subnet.

This requires a real native Linux TUN, `CAP_NET_ADMIN`, and kernel nftables IPv4
NAT support. Neither an `iptables` nor an `nft` executable is required. Relay mode,
dry runs, custom/native-mobile adapters, IPv6 advertisements, empty advertisements
and unsupported platforms fail explicitly when the setting is enabled.
It does **not** enable IP forwarding, change filtering policy, add return routes,
configure VXLAN, or fix the host-local UDP wildcard-bind issue below.

Rules live in a uniquely named private table. Graceful stop and failed startup
remove only ownership-proven rules and empty owned containers. Externally changed
or recreated state is preserved and cleanup errors are returned. Rules match the
TUN's interface index rather than its reusable name: a forced kill can leave an
inactive private table behind, but creating another `tun0` does not reactivate
that table. Remove orphaned tables administratively. Existing conntrack
translations are not globally flushed when rules are removed.

Masquerading hides original source addresses and is normally unnecessary when
return routes already exist, including routed FRR/Cilium designs. Leave it off
for the source-preserving VXLAN/BGP verification.


## VXLAN, FRR and Cilium deployments

The VPN TUN carries IPv4 packets, not Ethernet frames. VXLAN can run over mesh
virtual IPs and provide the Ethernet overlay; FRR can manage routed prefixes or
EVPN reachability according to the deployment's design.

- A VPN used only to carry VXLAN traffic between its own virtual IPs can leave
  `Advertise` empty. VXLAN termination and L2 bridging do not, by themselves,
  require the advertised-subnet L3 gateway role.
- Routed transit between the VPN and other interfaces requires the appropriate
  forwarding configuration where that transit occurs. In a regular Pod,
  sidecars share the Pod network namespace, not the node's namespace.
  `hostNetwork: true` changes that boundary. Configure sysctls through the
  cluster's permitted mechanisms; the VPN does not bypass admission policy.
- The VPN does not configure VXLAN/FRR/Cilium or take over externally managed
  routes. NAT remains off unless explicitly enabled. Existing route-ownership
  checks remain in force; do not apply masquerading indiscriminately to routed
  or EVPN designs.
- Account for VXLAN and any nested Cilium encapsulation when setting and testing
  the inner MTU. VPN connectivity alone does not establish BGP/EVPN convergence,
  cross-cluster policy, service discovery or Cilium ClusterMesh configuration.

---

## The Root Cause: UDP Wildcard Bind & Route Selection

When an application (like `iperf3` or a DNS server) listens on a wildcard address (`0.0.0.0`), the socket is connectionless. When a UDP packet arrives via the VPN tunnel and is processed locally:

1. **Client sends UDP:** The client sends a packet to the physical IP `172.31.34.205`. The packet enters the tunnel and arrives on the VPN host's `tun0` interface.
2. **Server receives UDP:** The destination is local, so the local application processes the packet.
3. **Server replies:** The application replies to the client's virtual IP `10.200.0.1`.
4. **Kernel selects Source IP:** Because the socket is bound to `0.0.0.0` (wildcard) and connectionless, the Linux kernel determines the reply's Source IP by performing a route lookup for `10.200.0.1`.
5. **Source IP Mismatch:** The route to `10.200.0.1` goes out of `tun0` (where the local virtual IP is `10.200.0.2`). Therefore, the kernel selects `10.200.0.2` as the reply packet's Source IP.
6. **Client Rejects:** The client receives a packet from `10.200.0.2` instead of `172.31.34.205`. The client's socket discards it and sends an ICMP Port Unreachable.

> [!NOTE]
> This issue **does not affect TCP** because TCP is connection-oriented. Once a TCP handshake is established on `172.31.34.205`, the kernel binds the socket to that IP and enforces it as the source IP for all subsequent packets in the connection.

---

## How to Resolve the Issue

For routed IPv4 transit to other hosts, configure forwarding on the gateway. The NAT rules below are optional workarounds for particular return-path or UDP cases, not mandatory VPN configuration; do not apply them blindly to VXLAN/FRR deployments.

### 1. Enable IP Forwarding
The VPN gateway must be allowed to forward packets between the virtual `tun0` interface and the physical interface (e.g., `eth0` or `ens5`).
```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

### 2. Optional MASQUERADE (SNAT) for other subnet hosts

If the destination LAN has no return route to client addresses, add
`-masquerade` to the existing gateway command, alongside its explicit
`-advertise` CIDRs. See the [scope and prerequisites above](#optional-gateway-masquerading).
Do not install a second broad POSTROUTING rule on top of the managed rules.

### 3. Configure DNAT for the VPN Host itself
To fix the UDP wildcard reply issue for services running *on the VPN host itself*, rewrite incoming packets destined to the physical IP to the virtual IP before they reach the application. The kernel's NAT engine will then automatically rewrite the reply's Source IP back to the physical IP.
```bash
sudo iptables -t nat -A PREROUTING -i tun0 -d 172.31.34.205 -j DNAT --to-destination 10.200.0.2
```
*(Replace `172.31.34.205` with the host's physical IP, and `10.200.0.2` with its virtual VPN IP).*

---

## Running inside a Kubernetes Pod

For an advertised-subnet Linux gateway, the Pod needs access to `/dev/net/tun`
and the networking capabilities required by the daemon. Select masquerading
explicitly through the chart/environment or CLI rather than installing duplicate
SNAT rules in an entrypoint. The static daemon image does not contain a shell or
firewall executables.

Sidecars and init containers in a regular Pod share the Pod's network namespace,
not the host's. A `hostNetwork` Pod uses the node namespace. Forwarding sysctls
must be configured through the cluster's permitted mechanisms; `NET_ADMIN`
does not guarantee writable sysctls. Do not change node-wide settings blindly.
The host-local UDP DNAT workaround above remains separate and externally managed.

