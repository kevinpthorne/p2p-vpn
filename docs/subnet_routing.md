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

Gateway forwarding, firewall permission, and NAT/upstream return routes remain
administrator responsibilities; the VPN does not configure them automatically.

## Inbound destination enforcement

Every endpoint checks received tunnel packets before writing them to TUN, on both
incoming streams and replies over outgoing streams. Only valid IPv4 packets for
the endpoint's exact mesh virtual IP or its own `Advertise` subnets are allowed.
The prefix in `TunIP` configures the interface; it does not grant access to the
whole mesh subnet. An empty `Advertise` allows only the endpoint's mesh IP.

For example, `-advertise 172.24.1.80/28` permits destinations in
`172.24.1.80–172.24.1.95`; it does not permit `172.24.1.100`. Use `/32` to expose a
single LAN address. A peer changing its routes or tunnel implementation cannot
expand the receiving endpoint's configured destination ranges. Remote route
advertisements, `IgnoredSubnets`, and `AcceptExitNode` do not expand this policy.
An endpoint explicitly advertising `0.0.0.0/0` permits all IPv4 destinations.

Invalid local IPv4 addresses or advertised subnets fail endpoint startup.
Malformed packets, IPv6 packets, and IPv4 source-routing options are rejected.
This is destination filtering, not a per-peer or per-service ACL; host firewall
rules still govern ports, forwarding, and any destination rewrites after TUN.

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

To resolve both forwarding to other hosts and local UDP replies, you must configure **IP forwarding** and **NAT rules** using `iptables` (or `nftables`) on the VPN gateway host/pod.

### 1. Enable IP Forwarding
The VPN gateway must be allowed to forward packets between the virtual `tun0` interface and the physical interface (e.g., `eth0` or `ens5`).
```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

### 2. Configure MASQUERADE (SNAT) for other Subnet Hosts
If you want the VPN client to reach other hosts in the physical subnet (e.g., `172.31.34.100`), the reply packets must route back through the VPN gateway. The easiest way is to masquerade the client's virtual IP as the gateway's physical IP:
```bash
sudo iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o eth0 -j MASQUERADE
```
*(Replace `eth0` with your active physical network interface).*

### 3. Configure DNAT for the VPN Host itself
To fix the UDP wildcard reply issue for services running *on the VPN host itself*, rewrite incoming packets destined to the physical IP to the virtual IP before they reach the application. The kernel's NAT engine will then automatically rewrite the reply's Source IP back to the physical IP.
```bash
sudo iptables -t nat -A PREROUTING -i tun0 -d 172.31.34.205 -j DNAT --to-destination 10.200.0.2
```
*(Replace `172.31.34.205` with the host's physical IP, and `10.200.0.2` with its virtual VPN IP).*

---

## Running inside a Kubernetes Pod

If the VPN daemon runs inside a Kubernetes Pod as a gateway, you can apply these rules in one of the following ways:

### Option A: Using an Entrypoint Script / Container Capabilities
To run `iptables` inside a container, the Pod must be granted the `NET_ADMIN` capability.

1. **Pod Configuration (`deployment.yaml`):**
   ```yaml
   securityContext:
     capabilities:
       add:
         - NET_ADMIN
   ```
2. **Container Entrypoint Script:**
   You can wrap the daemon startup in a script that detects the environment and runs the rules:
   ```bash
   #!/bin/sh
   # Enable IP Forwarding
   sysctl -w net.ipv4.ip_forward=1

   # Detect physical interface and IP (example targeting eth0)
   PHYS_INTF="eth0"
   PHYS_IP=$(ip -4 addr show dev "$PHYS_INTF" | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
   VIRT_IP="10.200.0.2"

   # Apply NAT Rules
   iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o "$PHYS_INTF" -j MASQUERADE
   iptables -t nat -A PREROUTING -i tun0 -d "$PHYS_IP" -j DNAT --to-destination "$VIRT_IP"

   # Start VPN Daemon
   exec ./p2p-vpn "$@"
   ```

### Option B: Using an Init Container
You can also run a privileged init container to enable IP forwarding on the host namespace, while keeping the main container less privileged (though `NET_ADMIN` is still required to create the `tun0` interface).
