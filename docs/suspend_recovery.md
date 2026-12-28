# Suspend, VM pause, and shutdown recovery

An endpoint samples the wall clock every five seconds. A gap greater than thirty
seconds (or a backward clock step of that size) retires existing peer connections,
tunnel streams, queues, and peer routes, then reconnects configured relays and
previous peers. Fresh handshakes reinstall peer routes. This works without guest
logind notifications when a laptop suspends its VM. Recovery deliberately drops
queued packets; applications must retransmit them.

The comparison uses the current wall clock, not buffered ticker timestamps or a
monotonic duration that might exclude time spent asleep. Ordinary idle tunnels
do not trigger recovery. Configured bootstrap relays are also retried every
fifteen seconds, with a ten-second bound per dial, when they are disconnected.
Normal DHT discovery continues during recovery.

Handshakes have a fifteen-second deadline covering both opening and established
stream I/O. Tunnel opening and each complete packet write have ten-second bounds.
Cancellation resets every watched stream, including superseded streams no longer
in the active-stream map. Shutdown rejects late stream registration and aborts
stream I/O before tearing down routes and the TUN. Idle tunnel reads are allowed;
they are interrupted by cancellation, connection closure, or resume recovery.

The packaged Linux desktop service and NixOS module use a thirty-second stop
deadline and allow systemd to send SIGKILL if graceful shutdown still fails.
Existing desktop units must be updated and `systemctl daemon-reload` run to
obtain that fallback; NixOS deployments obtain it on the next configuration rebuild.

## Diagnosis and scope

Regression tests reproduce handshakes that ignored cancellation after stream
creation, then verify bounded cancellation and connection/route rebuilding with
packet delivery between two local libp2p endpoints. They simulate a clock gap;
they do not suspend a physical laptop or prove the cause of a particular VM hang.
The pinned Linux TUN library already uses nonblocking descriptors.

Recovery reuses the existing host and its protected underlay. It covers stale
connections/NAT state when the guest's interface and IPv4 address remain usable.
Moving to another physical interface or changing the pinned local IPv4 address
still requires a full VPN session reconnect to rediscover the protected underlay.
If recovery fails, retain the daemon version, service unit, and
`journalctl -u p2p-vpn --since '30 minutes ago'` output around suspend and stop.
The resume-detection log distinguishes clock-gap recovery from ordinary peer loss.
