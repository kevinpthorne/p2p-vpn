#!/usr/bin/env python3
"""HTTP source-IP reporting and byte-exact UDP echo for the ephemeral proof."""
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLUSTER = os.environ["CLUSTER_NAME"]
LOCK = threading.Lock()
COUNTERS = {"http_requests": 0, "udp_packets": 0, "udp_bytes": 0, "udp_last_peer": None}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            COUNTERS["http_requests"] += 1
            stats = dict(COUNTERS)
        response = {
            "cluster": CLUSTER,
            "hostname": socket.gethostname(),
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "local_ip": self.connection.getsockname()[0],
            "path": self.path,
            "stats": stats,
        }
        body = json.dumps(response, sort_keys=True).encode() + b"\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(json.dumps({"event": "http", **response}), flush=True)

    def log_message(self, format, *args):
        pass


def udp_loop(sock):
    while True:
        data, peer = sock.recvfrom(65535)
        with LOCK:
            COUNTERS["udp_packets"] += 1
            COUNTERS["udp_bytes"] += len(data)
            COUNTERS["udp_last_peer"] = {"source_ip": peer[0], "source_port": peer[1], "bytes": len(data)}
        sock.sendto(data, peer)
        print(json.dumps({"event": "udp", "cluster": CLUSTER, "source_ip": peer[0], "source_port": peer[1], "bytes": len(data)}), flush=True)


if __name__ == "__main__":
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 9090))
    http = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    threading.Thread(target=udp_loop, args=(udp,), daemon=True).start()
    print(json.dumps({"event": "ready", "cluster": CLUSTER, "http": 8080, "udp": 9090}), flush=True)
    http.serve_forever()
