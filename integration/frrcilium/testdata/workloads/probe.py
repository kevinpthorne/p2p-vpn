#!/usr/bin/env python3
"""Direct pod-IP probes; Linux DF UDP makes the 1300-byte boundary observable."""
import argparse
import errno
import http.client
import ipaddress
import json
import socket
import sys


def http_probe(args):
    connection = http.client.HTTPConnection(args.peer, 8080, timeout=args.timeout)
    try:
        connection.request("GET", "/proof")
        response = connection.getresponse()
        body = json.loads(response.read())
        if response.status != 200:
            raise RuntimeError(f"HTTP status {response.status}")
        if args.expected_source and body["source_ip"] != args.expected_source:
            raise RuntimeError(f"source IP mismatch: {body['source_ip']} != {args.expected_source}")
        if args.expected_cluster and body["cluster"] != args.expected_cluster:
            raise RuntimeError(f"cluster mismatch: {body['cluster']} != {args.expected_cluster}")
        print(json.dumps({"probe": "http", "success": True, "response": body}, sort_keys=True))
    finally:
        connection.close()


def udp_probe(args, size):
    payload = bytes((index % 251 for index in range(size)))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(args.timeout)
        # Linux UAPI: IP_MTU_DISCOVER=10, IP_PMTUDISC_DO=2, IP_MTU=14.
        sock.setsockopt(socket.IPPROTO_IP, 10, 2)
        sock.connect((args.peer, 9090))
        local = sock.getsockname()
        if args.expected_source and local[0] != args.expected_source:
            raise RuntimeError(f"local source mismatch: {local[0]} != {args.expected_source}")
        try:
            sock.send(payload)
        except OSError as error:
            if args.mode == "mtu" and error.errno == errno.EMSGSIZE:
                print(json.dumps({"probe": "mtu", "success": True, "rejected_udp_bytes": size, "ipv4_bytes": size + 28, "errno": "EMSGSIZE", "kernel_path_mtu": sock.getsockopt(socket.IPPROTO_IP, 14), "source_ip": local[0]}))
                return
            raise
        if args.mode == "mtu":
            raise RuntimeError("oversized DF UDP send unexpectedly succeeded")
        echoed = sock.recv(65535)
        if echoed != payload:
            raise RuntimeError(f"UDP echo mismatch: received {len(echoed)} bytes")
        connection = http.client.HTTPConnection(args.peer, 8080, timeout=args.timeout)
        try:
            connection.request("GET", "/udp-source-proof")
            response = connection.getresponse()
            report = json.loads(response.read())
            if response.status != 200:
                raise RuntimeError(f"UDP stats HTTP status {response.status}")
            observed = report["stats"]["udp_last_peer"]
            if not observed or (observed["source_ip"], observed["source_port"], observed["bytes"]) != (local[0], local[1], size):
                raise RuntimeError(f"server-observed UDP source/size mismatch: {observed}, expected {local} / {size}")
            if args.expected_cluster and report["cluster"] != args.expected_cluster:
                raise RuntimeError(f"cluster mismatch: {report['cluster']} != {args.expected_cluster}")
        finally:
            connection.close()
        print(json.dumps({"probe": "udp", "success": True, "udp_bytes": size, "ipv4_bytes": size + 28, "df": True, "source_ip": local[0], "peer_ip": args.peer, "server_observed_udp": observed, "remote_cluster": report["cluster"], "kernel_path_mtu": sock.getsockopt(socket.IPPROTO_IP, 14)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("http", "udp", "mtu"))
    parser.add_argument("peer", type=lambda value: str(ipaddress.IPv4Address(value)))
    parser.add_argument("--size", type=int, default=1272)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--expected-source")
    parser.add_argument("--expected-cluster")
    args = parser.parse_args()
    if not 1 <= args.size <= 65507:
        parser.error("--size must be between 1 and 65507 bytes")
    try:
        if args.mode == "http":
            http_probe(args)
        elif args.mode == "mtu":
            # A 1273-byte UDP payload + 20-byte IPv4 + 8-byte UDP exceeds 1300.
            udp_probe(args, 1273)
        else:
            udp_probe(args, args.size)
    except (OSError, ValueError, RuntimeError, http.client.HTTPException) as error:
        print(json.dumps({"probe": args.mode, "success": False, "error": str(error)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
