# Behavior engine (stand-in, Person 4 replaces BehaviorTracker)

from collections import deque
from datetime import datetime

from .capabilities import EVENT_CAPABILITIES


def _ts(event):
    try:
        return datetime.fromisoformat(str(event.get("ts")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


class BehaviorTracker:
    def __init__(self, static: dict):
        self.static = static or {}
        self.static_caps = {i.get("capability") for i in self.static.get("imports", []) if i.get("capability")}
        self.dropped = set()
        self.connect_times = deque()
        self.fired = set()
        self.counter = 0

    def _evidence(self, source, ref, category, strength, rule_confidence, event_ids, static_refs=None):
        self.counter += 1
        return {
            "evidence_id": f"ev_{self.counter}",
            "source": source,
            "source_ref": ref,
            "category": category,
            "strength": strength,
            "rule_confidence": rule_confidence,
            "event_ids": event_ids,
            "static_refs": static_refs or [],
        }

    def _once(self, key):
        if key in self.fired:
            return False
        self.fired.add(key)
        return True

    def process(self, event: dict) -> list:
        out = []
        etype = event.get("type", "")
        details = event.get("details") or {}
        eid = event.get("event_id")

        if etype in ("file.create", "file.write") and details.get("path"):
            self.dropped.add(details["path"])

        if etype == "process.create":
            candidates = [details.get("exe", "")] + str(details.get("cmdline", "")).split()
            hit = next((c for c in candidates if c in self.dropped), None)
            if hit and self._once("drop_exec:" + hit):
                ev = self._evidence("rule", "DROP_AND_EXECUTE@v1", "dropper", 0.85, 0.8, [eid])
                out.append(({"source": "rule", "title": "DROP_AND_EXECUTE", "message": f"Wrote {hit} then executed it"}, ev))

        if etype == "net.connect":
            if "network" in self.static_caps and self._once("net_confirmed"):
                ev = self._evidence("rule", "NETWORK_CONFIRMED@v1", "network", 0.7, 0.85, [eid], ["imports:network"])
                out.append(({"source": "rule", "title": "NETWORK_CONFIRMED", "message": "Network capability in imports and observed at runtime"}, ev))
            now = _ts(event)
            self.connect_times.append(now)
            while self.connect_times and now - self.connect_times[0] > 60:
                self.connect_times.popleft()
            if len(self.connect_times) > 15 and self._once("connect_rate"):
                ev = self._evidence("threshold", "net.connect > 15/60s", "network", 0.8, 0.75, [eid])
                out.append(({"source": "threshold", "title": "CONNECT_RATE", "message": f"{len(self.connect_times)} connections in 60 s (limit 15)"}, ev))

        if etype == "memory.protect" and "x" in str(details.get("perms", "")) and "w" in str(details.get("perms", "")):
            if self._once("rwx"):
                ev = self._evidence("rule", "RWX_MEMORY@v1", "injection", 0.6, 0.7, [eid])
                out.append(({"source": "rule", "title": "RWX_MEMORY", "message": "Memory made writable and executable"}, ev))

        return out

    def static_evidence(self) -> list:
        out = []
        flags = self.static.get("flags", [])
        if "high_entropy_section" in flags:
            out.append(self._evidence("static", "high_entropy_section", "packing", 0.5, 0.6, [], ["sections"]))
        if "code injection" in self.static_caps:
            out.append(self._evidence("static", "injection_imports", "injection", 0.4, 0.6, [], ["imports:injection"]))
        return out

    def runtime_capabilities(self, events: list) -> dict:
        caps = {}
        root_pid = events[0].get("pid") if events else None
        for e in events:
            if e.get("type") == "process.create" and e.get("pid") == root_pid:
                continue
            cap = EVENT_CAPABILITIES.get(e.get("type"))
            if cap:
                caps.setdefault(cap, []).append(e.get("event_id"))
        return caps
