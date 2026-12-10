"""Analyst live-investigation VM controls with admin safety-limit clamping.

Implements Stage 5 commands:
  - pause(job_id): virsh suspend
  - resume(job_id): virsh resume
  - extend(job_id, new_duration_s): clamped to min(analyst_value, admin_max)
  - terminate(job_id): virsh destroy
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AdminSafetyLimits:
    """Admin-only safety limits loaded from PostgreSQL `safety_limits` table."""

    max_duration_s: int = 300
    max_vcpus: int = 2
    max_memory_mib: int = 2048
    max_cpu_quota_usec: int = 160_000
    max_disk_write_bytes: int = 2 * 1024 * 1024 * 1024
    max_packets_per_sec: int = 5000

    def clamp_duration(self, analyst_value_s: int) -> int:
        """Enforce effective = min(analyst_value, admin_max) with a positive floor."""
        if analyst_value_s <= 0:
            raise ValueError("requested duration must be positive")
        return min(analyst_value_s, self.max_duration_s)


class VMController:
    """Controls active libvirt sandbox domains for analyst live-investigation actions."""

    def __init__(
        self,
        limits: AdminSafetyLimits,
        virsh_bin: str = "virsh",
        work_root: Path = Path("/var/lib/chimera/runs"),
    ) -> None:
        self.limits = limits
        self.virsh_bin = virsh_bin
        self.work_root = work_root
        self._effective_deadlines: dict[str, int] = {}

    @staticmethod
    def domain_name(job_id: str) -> str:
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in job_id)
        return f"chimera-{safe}"

    def _run_virsh(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.virsh_bin, *args],
            check=True,
            capture_output=True,
            text=True,
        )

    def pause(self, job_id: str) -> dict[str, str]:
        domain = self.domain_name(job_id)
        self._run_virsh("suspend", domain)
        return {"job_id": job_id, "domain": domain, "state": "PAUSED"}

    def resume(self, job_id: str) -> dict[str, str]:
        domain = self.domain_name(job_id)
        self._run_virsh("resume", domain)
        return {"job_id": job_id, "domain": domain, "state": "ANALYZING"}

    def extend(self, job_id: str, requested_total_duration_s: int) -> dict[str, int | str]:
        """Extend run duration, strictly clamped by admin safety_limits."""
        effective = self.limits.clamp_duration(requested_total_duration_s)
        self._effective_deadlines[job_id] = effective
        run_dir = self.work_root / job_id
        if run_dir.exists():
            (run_dir / "deadline_s").write_text(str(effective), encoding="utf-8")
        return {
            "job_id": job_id,
            "requested_s": requested_total_duration_s,
            "effective_s": effective,
            "admin_max_s": self.limits.max_duration_s,
        }

    def terminate(self, job_id: str) -> dict[str, str]:
        domain = self.domain_name(job_id)
        run_dir = self.work_root / job_id
        if run_dir.exists():
            (run_dir / "terminated.flag").write_text("1", encoding="utf-8")
        self._run_virsh("destroy", domain)
        self._effective_deadlines.pop(job_id, None)
        return {"job_id": job_id, "domain": domain, "state": "RUN_ENDED"}

    def dump_memory(self, job_id: str, output_path: str) -> str:
        """Optional end-of-run memory dump before VM destruction."""
        domain = self.domain_name(job_id)
        self._run_virsh("dump", domain, output_path, "--memory-only")
        return output_path
