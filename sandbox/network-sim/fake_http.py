#!/usr/bin/env python3
"""CHIMERA Host-side Fake HTTP Server (INetSim-style).

Binds strictly to the isolated libvirt bridge IP (10.13.37.1:80) so sandboxed
samples performing C2/HTTP beacons receive realistic 200 OK responses while
every request is logged on the host.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer


def make_handler(log_file: str) -> type[BaseHTTPRequestHandler]:
    class FakeHttpHandler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            content_len = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(min(content_len, 4096)) if content_len > 0 else b""
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "src_ip": self.client_address[0],
                "method": self.command,
                "host": self.headers.get("Host", ""),
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "body_len": len(body),
            }
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

            payload = b'{"status":"ok","cmd":"noop"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_HEAD = _handle

        def log_message(self, format: str, *args: object) -> None:
            return

    return FakeHttpHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="CHIMERA Isolated Fake HTTP Responder")
    parser.add_argument("--bind", default="10.13.37.1")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--log-file", default="/var/log/chimera/fake_http.jsonl")
    args = parser.parse_args()

    server = HTTPServer((args.bind, args.port), make_handler(args.log_file))
    print(f"[fake_http] listening on {args.bind}:{args.port} (isolated bridge only)")
    server.serve_forever()


if __name__ == "__main__":
    main()
