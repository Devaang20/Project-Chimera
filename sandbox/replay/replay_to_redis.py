#!/usr/bin/env python3
"""CHIMERA Recorded CES Event Replay Tool (PDF Section 2.3 & Section 7 fallback).

Replays a recorded CES JSONL trace (e.g. sandbox/replay/windows_etw_sample.jsonl)
into Redis Streams (`XADD chimera:events:<job_id>`) with rewritten job_id and fresh
monotonic timestamps/sequence numbers so Behavioral Engine & UI can test Windows
ETW streams deterministically when a live Windows VM is not running.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import redis


def replay_jsonl(
    *,
    jsonl_path: Path,
    job_id: str,
    redis_url: str = "redis://127.0.0.1:6379/0",
    delay_ms: int = 0,
) -> int:
    client = redis.Redis.from_url(redis_url, decode_responses=True)
    stream_key = f"chimera:events:{job_id}"
    count = 0

    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        count += 1
        event["job_id"] = job_id
        event["seq"] = count
        event["ts"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        payload = json.dumps(event, separators=(",", ":"))
        client.xadd(
            stream_key,
            {
                "event_id": event["event_id"],
                "seq": str(count),
                "type": event["type"],
                "payload": payload,
            },
            maxlen=100_000,
            approximate=True,
        )
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

    return count


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay recorded CES JSONL events to Redis Streams")
    parser.add_argument("--input", required=True, type=Path, help="Path to CES JSONL fixture")
    parser.add_argument("--job-id", required=True, help="Target CHIMERA job_id")
    parser.add_argument("--redis-url", default="redis://127.0.0.1:6379/0")
    parser.add_argument("--delay-ms", type=int, default=0, help="Optional delay between events (ms)")
    args = parser.parse_args()

    n = replay_jsonl(
        jsonl_path=args.input,
        job_id=args.job_id,
        redis_url=args.redis_url,
        delay_ms=args.delay_ms,
    )
    print(f"[replay] pushed {n} recorded CES events to chimera:events:{args.job_id}")


if __name__ == "__main__":
    main()
