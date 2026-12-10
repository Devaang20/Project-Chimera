#!/usr/bin/env python3
"""CHIMERA Host-side Fake DNS Server (INetSim-style).

Binds strictly to the isolated libvirt bridge IP (10.13.37.1:53) and resolves all
A queries to 10.13.37.1 so sandboxed malware believes it has DNS/Internet access
without ever reaching the real network.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
from datetime import datetime, timezone


def build_dns_response(query: bytes, answer_ip: str) -> tuple[bytes, str]:
    """Parse a minimal DNS A-record query and return a synthetic response + qname."""
    tx_id = query[:2]
    idx = 12
    labels: list[str] = []
    while idx < len(query) and query[idx] != 0:
        length = query[idx]
        idx += 1
        labels.append(query[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    qname = ".".join(labels)
    question_end = idx + 5  # null byte + qtype(2) + qclass(2)
    question = query[12:question_end]

    # Standard response, no error, 1 question, 1 answer
    header = tx_id + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    # Pointer to qname at offset 12 (0xC00C), Type A (1), Class IN (1), TTL 60, RDLEN 4
    answer = struct.pack(">HHHLH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(answer_ip)
    return header + question + answer, qname


def main() -> None:
    parser = argparse.ArgumentParser(description="CHIMERA Isolated Fake DNS Responder")
    parser.add_argument("--bind", default="10.13.37.1", help="Isolated bridge IP to bind")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--log-file", default="/var/log/chimera/fake_dns.jsonl")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    print(f"[fake_dns] listening on {args.bind}:{args.port} (isolated bridge only)")

    while True:
        data, addr = sock.recvfrom(512)
        if len(data) < 13:
            continue
        response, qname = build_dns_response(data, args.bind)
        sock.sendto(response, addr)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "src_ip": addr[0],
            "qname": qname,
            "answered_ip": args.bind,
        }
        with open(args.log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


if __name__ == "__main__":
    main()
