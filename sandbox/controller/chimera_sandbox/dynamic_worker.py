"""Celery Dynamic Worker & Analyst Control entry points (Person 1 <-> Person 2 contract).

Person 1's Celery `dynamic_task` calls `run_dynamic_job(...)` and receives a dict
conforming strictly to `sandbox/schemas/run_result.schema.json`.
Person 1's FastAPI analyst control endpoints call `control_dynamic_job(...)`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .controls import AdminSafetyLimits, VMController
from .vm_manager import SandboxRunConfig, SandboxVMManager


def build_safety_limits(limits_dict: dict[str, Any] | None = None) -> AdminSafetyLimits:
    """Construct AdminSafetyLimits from a PostgreSQL `safety_limits` row or frontend payload."""
    if not limits_dict:
        return AdminSafetyLimits()

    max_duration_s = limits_dict.get("max_duration_s", limits_dict.get("max_duration_sec", 300))
    max_memory_mib = limits_dict.get("max_memory_mib", limits_dict.get("max_memory_mb", 2048))
    if "max_disk_write_bytes" in limits_dict:
        max_disk_write_bytes = int(limits_dict["max_disk_write_bytes"])
    elif "max_disk_write_mb" in limits_dict:
        max_disk_write_bytes = int(limits_dict["max_disk_write_mb"]) * 1024 * 1024
    else:
        max_disk_write_bytes = 2 * 1024 * 1024 * 1024
    max_packets_per_sec = limits_dict.get(
        "max_packets_per_sec", limits_dict.get("max_packets_per_s", 5000)
    )

    return AdminSafetyLimits(
        max_duration_s=int(max_duration_s),
        max_vcpus=int(limits_dict.get("max_vcpus", 2)),
        max_memory_mib=int(max_memory_mib),
        max_cpu_quota_usec=int(limits_dict.get("max_cpu_quota_usec", 160_000)),
        max_disk_write_bytes=max_disk_write_bytes,
        max_packets_per_sec=int(max_packets_per_sec),
    )


def run_dynamic_job(
    *,
    job_id: str,
    sample_path: str | Path,
    platform: str = "linux",
    requested_duration_s: int = 120,
    redis_url: str = "redis://127.0.0.1:6379/0",
    admin_limits: dict[str, Any] | None = None,
    capture_pcap: bool = True,
    capture_memory_dump: bool = False,
) -> dict[str, Any]:
    """Execute a full disposable KVM/QEMU dynamic run and return run_result JSON dict."""
    limits = build_safety_limits(admin_limits)
    manager = SandboxVMManager(limits)
    cfg = SandboxRunConfig(
        job_id=job_id,
        sample_path=Path(sample_path),
        platform=platform,
        requested_duration_s=requested_duration_s,
        redis_url=redis_url,
        capture_pcap=capture_pcap,
        capture_memory_dump=capture_memory_dump,
    )
    return manager.run_sample(cfg).to_dict()


def control_dynamic_job(
    *,
    job_id: str,
    action: str,
    admin_limits: dict[str, Any] | None = None,
    requested_duration_s: int | None = None,
    extend_sec: int | None = None,
    work_root: Path = Path("/var/lib/chimera/runs"),
) -> dict[str, Any]:
    """Dispatch an analyst Stage 5 control command (`pause`, `resume`, `extend`, `terminate`)."""
    controller = VMController(build_safety_limits(admin_limits), work_root=work_root)
    if action == "pause":
        return controller.pause(job_id)
    if action == "resume":
        return controller.resume(job_id)
    if action == "extend":
        if requested_duration_s is None:
            if extend_sec is None:
                raise ValueError("extend requires requested_duration_s or extend_sec")
            if extend_sec <= 0:
                raise ValueError("extend_sec must be positive")
            deadline_file = work_root / job_id / "deadline_s"
            base_s = 120
            if deadline_file.exists():
                try:
                    base_s = int(deadline_file.read_text(encoding="utf-8").strip())
                except ValueError:
                    pass
            requested_duration_s = base_s + extend_sec
        return controller.extend(job_id, requested_duration_s)
    if action == "terminate":
        return controller.terminate(job_id)
    raise ValueError(f"unsupported analyst control action: {action!r}")
