# Rate limiting: simple in-memory sliding window per user

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException

_lock = threading.Lock()
_hits = defaultdict(deque)


def check(key: str, limit: int, window_s: int = 60):
    now = time.monotonic()
    with _lock:
        hits = _hits[key]
        while hits and now - hits[0] > window_s:
            hits.popleft()
        if len(hits) >= limit:
            raise HTTPException(429, f"Too many uploads: limit is {limit} per {window_s} s. Try again shortly.")
        hits.append(now)
