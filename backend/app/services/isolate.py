# Isolated static analysis: parse hostile files in a child process with time and memory limits

import json
import os
import signal
import subprocess
import sys

from .. import config

WORKER_MODULE = "app.engines.static_worker"


class StaticFailed(Exception):
    pass


def _limits():
    import resource

    memory = config.STATIC_MEMORY_MB * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (config.STATIC_TIMEOUT_S, config.STATIC_TIMEOUT_S + 1))


def run_static(path: str) -> dict:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", WORKER_MODULE, path],
            cwd=config.BASE_DIR,
            capture_output=True,
            timeout=config.STATIC_TIMEOUT_S,
            preexec_fn=_limits if os.name == "posix" else None,
        )
    except subprocess.TimeoutExpired:
        raise StaticFailed(f"timed out after {config.STATIC_TIMEOUT_S} s")

    if proc.returncode != 0:
        stderr = proc.stderr.decode(errors="replace")
        memory_signs = ("MemoryError", "Cannot allocate memory", "failed to map segment", "std::bad_alloc")
        if any(m in stderr for m in memory_signs) or proc.returncode in (-signal.SIGKILL, -signal.SIGSEGV, -signal.SIGABRT):
            raise StaticFailed(f"exceeded the {config.STATIC_MEMORY_MB} MB memory limit or crashed")
        if proc.returncode == -signal.SIGXCPU:
            raise StaticFailed(f"exceeded the {config.STATIC_TIMEOUT_S} s CPU limit")
        raise StaticFailed("parser error: " + (stderr.strip().splitlines() or ["unknown"])[-1][:300])

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise StaticFailed("worker returned invalid output")
