# Dynamic engine adapter: fake | replay | sandbox modes

import json
import threading
import time
import uuid
from datetime import datetime, timezone

from .. import config


class RunContext:
    def __init__(self, job_id, sample_path, platform, duration_s, static, limits, emit, check):
        self.job_id = job_id
        self.sample_path = sample_path
        self.platform = platform
        self.duration_s = duration_s
        self.static = static or {}
        self.limits = limits
        self.emit = emit
        self.check = check


def _now():
    return datetime.now(timezone.utc).isoformat()


def _event(ctx, seq, etype, pid, ppid, name, details):
    return {
        "event_id": uuid.uuid4().hex[:26].upper(),
        "job_id": ctx.job_id,
        "platform": ctx.platform,
        "type": etype,
        "ts": _now(),
        "seq": seq,
        "pid": pid,
        "ppid": ppid,
        "process_name": name,
        "details": details,
    }


def _run_result(ctx, coverage, reason, started, events_total):
    factors = config.DEFAULT_POLICY_BODY["coverage_factors"]
    return {
        "job_id": ctx.job_id,
        "platform": ctx.platform,
        "coverage": coverage,
        "coverage_factor": factors.get(coverage, 0.5),
        "termination_reason": reason,
        "duration_configured_s": ctx.duration_s,
        "duration_actual_s": round(time.time() - started, 2),
        "events_total": events_total,
        "events_lost": 0,
        "evasion_indicators": [],
        "network_summary": {"dns": [], "http": [], "ips": []},
        "mode": config.DYNAMIC_MODE,
    }


def _plan_fake_events(ctx):
    caps = {i.get("capability") for i in ctx.static.get("imports", [])}
    strings = ctx.static.get("strings", [])
    paths = [s["value"] for s in strings if s["kind"] == "path"]
    ips = [s["value"] for s in strings if s["kind"] == "ip"] or ["10.13.37.2"]
    name = "sample"
    plan = [("process.create", 4300, 1, name, {"exe": "/sample/" + name})]
    for p in paths[:2]:
        plan.append(("file.create", 4300, 1, name, {"path": p}))
    if "process creation" in caps:
        plan.append(("process.create", 4312, 4300, "child", {"exe": "/bin/sh"}))
    if "network" in caps:
        for _ in range(3):
            plan.append(("net.connect", 4300, 1, name, {"ip": ips[0], "port": 9000}))
    if "memory permission changes" in caps:
        plan.append(("memory.protect", 4300, 1, name, {"perms": "rwx"}))
    plan.append(("process.exit", 4300, 1, name, {"code": 0}))
    return plan


def _stream(ctx, items, build):
    started = time.time()
    delay = config.FAKE_DYNAMIC_SECONDS / max(len(items), 1)
    seq = 0
    for item in items:
        while True:
            state = ctx.check()
            if state == "stop":
                return _run_result(ctx, "ANALYST_TERMINATED", "analyst_terminated", started, seq)
            if state != "pause":
                break
            time.sleep(0.5)
        seq += 1
        ctx.emit(build(seq, item))
        if delay:
            time.sleep(delay)
    return _run_result(ctx, "FULL", "completed", started, seq)


def _run_fake(ctx):
    plan = _plan_fake_events(ctx)
    return _stream(ctx, plan, lambda seq, p: _event(ctx, seq, *p))


def _run_replay(ctx):
    if not config.REPLAY_FILE:
        raise RuntimeError("DYNAMIC_MODE=replay needs REPLAY_FILE pointing to a CES .jsonl file")
    with open(config.REPLAY_FILE, encoding="utf-8") as f:
        recorded = [json.loads(line) for line in f if line.strip()]

    def build(seq, event):
        event = dict(event)
        event.update({"job_id": ctx.job_id, "seq": seq, "ts": _now(), "event_id": uuid.uuid4().hex[:26].upper()})
        return event

    return _stream(ctx, recorded, build)


def _run_sandbox(ctx):
    import redis
    from chimera_sandbox import run_dynamic_job

    client = redis.Redis.from_url(config.REDIS_URL, decode_responses=True)
    key = f"chimera:events:{ctx.job_id}"
    done = threading.Event()

    def reader():
        last_id = "0-0"
        while True:
            for _, entries in client.xread({key: last_id}, block=1000, count=500) or []:
                for entry_id, fields in entries:
                    last_id = entry_id
                    ctx.emit(json.loads(fields["payload"]))
            if done.is_set() and not client.xread({key: last_id}, count=1):
                return

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    try:
        result = run_dynamic_job(
            job_id=ctx.job_id,
            sample_path=ctx.sample_path,
            platform=ctx.platform,
            requested_duration_s=ctx.duration_s,
            redis_url=config.REDIS_URL,
            admin_limits=ctx.limits,
        )
    finally:
        done.set()
        thread.join(timeout=30)
    result["mode"] = "sandbox"
    return result


def run(ctx: RunContext) -> dict:
    mode = config.DYNAMIC_MODE
    if mode == "fake":
        return _run_fake(ctx)
    if mode == "replay":
        return _run_replay(ctx)
    if mode == "sandbox":
        return _run_sandbox(ctx)
    raise RuntimeError(f"Unknown DYNAMIC_MODE: {mode}")


def control(job_id: str, action: str, limits: dict, extend_sec: int | None = None) -> dict | None:
    if config.DYNAMIC_MODE != "sandbox":
        return None
    from chimera_sandbox import control_dynamic_job

    return control_dynamic_job(job_id=job_id, action=action, admin_limits=limits, extend_sec=extend_sec)
