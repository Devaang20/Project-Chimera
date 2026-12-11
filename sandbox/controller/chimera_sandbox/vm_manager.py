"""CHIMERA Disposable Sandbox VM Manager (KVM/QEMU + libvirt).

Full Stage 3 lifecycle:
  1. Create ephemeral qcow2 overlay on top of read-only golden image (`clean`).
  2. Render hardened libvirt domain XML (seccomp, sVirt, isolated network, virtio-serial).
  3. Start host-side PCAP capture, Rust host-relay (virtio-serial -> Redis Streams),
     and Rust safety watchdog (250ms cgroup poll -> virsh destroy).
  4. Boot VM, push sample strictly over virtio-serial (verified by SHA-256), execute sample.
  5. Wait until completion/timeout/watchdog stop; optional memory dump.
  6. Always destroy VM, flush PCAP, delete ephemeral overlay, and return RunResult coverage.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .controls import AdminSafetyLimits, VMController
from .coverage import RunResult, classify_coverage
from .pcap_capture import HostPcapCapture


@dataclass
class SandboxRunConfig:
    job_id: str
    sample_path: Path
    platform: str = "linux"  # "linux" | "windows"
    requested_duration_s: int = 120
    redis_url: str = "redis://127.0.0.1:6379/0"
    golden_image_path: Path = Path("/var/lib/chimera/images/chimera-linux-golden.qcow2")
    work_root: Path = Path("/var/lib/chimera/runs")
    libvirt_templates_dir: Path = Path(__file__).resolve().parents[2] / "libvirt"
    host_relay_bin: str = "host-relay"
    watchdog_bin: str = "watchdog"
    capture_pcap: bool = True
    capture_memory_dump: bool = False


def encode_wire_frame(payload: dict) -> bytes:
    """Encode a 4-byte big-endian length-prefixed JSON frame matching ces-common."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


class SandboxVMManager:
    """Orchestrates ephemeral KVM/QEMU sandbox runs for the Dynamic Celery Worker."""

    def __init__(self, limits: AdminSafetyLimits) -> None:
        self.limits = limits
        self.controls = VMController(limits)

    def create_overlay(self, golden_base: Path, overlay_path: Path) -> Path:
        overlay_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-b",
                str(golden_base),
                "-F",
                "qcow2",
                str(overlay_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        os.chmod(overlay_path, 0o666)
        return overlay_path

    @staticmethod
    def resolve_qemu_pid_and_cgroup(domain: str) -> tuple[int | None, Path]:
        """Resolve the QEMU host PID and its cgroup v2 directory for a running domain."""
        pid: int | None = None
        pid_file = Path(f"/run/libvirt/qemu/{domain}.pid")
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
            except ValueError:
                pid = None

        if pid is None:
            pgrep = subprocess.run(
                ["pgrep", "-f", f"guest={domain},"],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in pgrep.stdout.splitlines():
                if line.strip().isdigit():
                    pid = int(line.strip())
                    break

        if pid is not None:
            cgroup_proc = Path(f"/proc/{pid}/cgroup")
            if cgroup_proc.exists():
                for line in cgroup_proc.read_text(encoding="utf-8").splitlines():
                    if line.startswith("0::"):
                        rel = line[3:].strip().lstrip("/")
                        return pid, Path("/sys/fs/cgroup") / rel

        slice_dir = Path("/sys/fs/cgroup/machine.slice")
        if slice_dir.exists():
            for candidate in slice_dir.glob("machine-qemu*.scope"):
                normalized = candidate.name.replace(r"\x2d", "-").replace(r"\x5f", "_")
                if domain in normalized:
                    return pid, candidate
        return pid, slice_dir / f"machine-qemu\\x2d{domain}.scope"

    def render_domain_xml(
        self,
        *,
        templates_dir: Path,
        platform: str,
        domain_name: str,
        overlay_path: Path,
        virtio_socket_path: Path,
        tap_iface: str,
        enable_apparmor: bool = True,
    ) -> str:
        env = Environment(loader=FileSystemLoader(str(templates_dir)), autoescape=False)
        template_name = "domain-windows.xml.j2" if platform == "windows" else "domain-linux.xml.j2"
        template = env.get_template(template_name)
        return template.render(
            domain_name=domain_name,
            memory_mib=self.limits.max_memory_mib,
            vcpus=self.limits.max_vcpus,
            cpu_quota_usec=self.limits.max_cpu_quota_usec,
            overlay_qcow2_path=str(overlay_path),
            virtio_socket_path=str(virtio_socket_path),
            tap_iface=tap_iface,
            enable_apparmor=enable_apparmor,
        )

    @staticmethod
    def push_and_exec_over_virtio(sock_path: Path, job_id: str, sample_path: Path) -> None:
        """Transfer sample strictly via virtio-serial (never network shares)."""
        data = sample_path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        push_frame = encode_wire_frame(
            {
                "kind": "sample.push",
                "job_id": job_id,
                "filename": sample_path.name,
                "sha256": sha256,
                "content_b64": base64.b64encode(data).decode("ascii"),
            }
        )
        exec_frame = encode_wire_frame(
            {
                "kind": "sample.exec",
                "job_id": job_id,
                "args": [],
            }
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(15.0)
            s.connect(str(sock_path))
            s.sendall(push_frame)
            s.sendall(exec_frame)

    def run_sample(self, cfg: SandboxRunConfig) -> RunResult:
        effective_duration = self.limits.clamp_duration(cfg.requested_duration_s)
        domain = self.controls.domain_name(cfg.job_id)
        run_dir = cfg.work_root / cfg.job_id
        run_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(run_dir, 0o777)

        overlay_path = run_dir / "overlay.qcow2"
        xml_path = run_dir / "domain.xml"
        virtio_sock = run_dir / "agent.sock"
        relay_summary_path = run_dir / "relay_summary.json"
        watchdog_report_path = run_dir / "watchdog_report.json"
        deadline_file = run_dir / "deadline_s"
        started_flag = run_dir / "sample_started"
        terminated_flag = run_dir / "terminated.flag"
        pcap_path = run_dir / "capture.pcap"
        memdump_path = run_dir / "memory.dump"
        tap_iface = f"chim{cfg.job_id[-6:]}"

        if terminated_flag.exists():
            terminated_flag.unlink()
        if started_flag.exists():
            started_flag.unlink()
        deadline_file.write_text(str(effective_duration), encoding="utf-8")

        pcap = HostPcapCapture()
        relay_proc: subprocess.Popen[bytes] | None = None
        watchdog_proc: subprocess.Popen[bytes] | None = None
        started = time.monotonic()
        actual_memdump: str | None = None
        normal_timeout = False

        try:
            self.create_overlay(cfg.golden_image_path, overlay_path)
            xml_content = self.render_domain_xml(
                templates_dir=cfg.libvirt_templates_dir,
                platform=cfg.platform,
                domain_name=domain,
                overlay_path=overlay_path,
                virtio_socket_path=virtio_sock,
                tap_iface=tap_iface,
                enable_apparmor=Path("/sys/kernel/security/apparmor").exists(),
            )
            xml_path.write_text(xml_content, encoding="utf-8")

            if cfg.capture_pcap:
                pcap.start(pcap_path)

            subprocess.run(["virsh", "create", str(xml_path)], check=True)

            # Wait briefly for QEMU to bind the virtio-serial Unix socket
            deadline = time.monotonic() + 15.0
            while not virtio_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.2)

            relay_proc = subprocess.Popen(
                [
                    cfg.host_relay_bin,
                    "--job-id",
                    cfg.job_id,
                    "--redis-url",
                    cfg.redis_url,
                    "--unix-socket",
                    str(virtio_sock),
                    "--push-sample",
                    str(cfg.sample_path),
                    "--started-flag",
                    str(started_flag),
                    "--summary-out",
                    str(relay_summary_path),
                ]
            )

            qemu_pid, cgroup_dir = self.resolve_qemu_pid_and_cgroup(domain)
            wd_cmd = [
                cfg.watchdog_bin,
                "--domain",
                domain,
                "--job-id",
                cfg.job_id,
                "--cgroup-dir",
                str(cgroup_dir),
                "--tap-iface",
                tap_iface,
                "--max-wall-clock-s",
                str(self.limits.max_duration_s),
                "--admin-max-wall-clock-s",
                str(self.limits.max_duration_s),
                "--max-memory-bytes",
                str(self.limits.max_memory_mib * 1024 * 1024),
                "--max-disk-write-bytes",
                str(self.limits.max_disk_write_bytes),
                "--max-packets-per-sec",
                str(self.limits.max_packets_per_sec),
                "--report-out",
                str(watchdog_report_path),
            ]
            if qemu_pid is not None:
                wd_cmd.extend(["--qemu-pid", str(qemu_pid)])
            watchdog_proc = subprocess.Popen(wd_cmd)

            # Count effective_duration once guest agent signals sample start (admin cap still guards total wall clock)
            sample_started_at: float | None = None
            while True:
                if deadline_file.exists():
                    try:
                        effective_duration = self.limits.clamp_duration(
                            int(deadline_file.read_text(encoding="utf-8").strip())
                        )
                    except ValueError:
                        pass
                if sample_started_at is None and started_flag.exists():
                    sample_started_at = time.monotonic()
                if (
                    sample_started_at is not None
                    and time.monotonic() >= sample_started_at + effective_duration
                ):
                    normal_timeout = True
                    break
                if time.monotonic() >= started + self.limits.max_duration_s + 5:
                    break
                if watchdog_proc.poll() is not None or relay_proc.poll() is not None:
                    break
                time.sleep(0.5)

            if cfg.capture_memory_dump:
                try:
                    actual_memdump = self.controls.dump_memory(cfg.job_id, str(memdump_path))
                except subprocess.CalledProcessError:
                    actual_memdump = None

        finally:
            # Always destroy VM and delete ephemeral overlay
            subprocess.run(["virsh", "destroy", domain], check=False, capture_output=True)
            pcap.stop()
            for proc in (relay_proc, watchdog_proc):
                if proc is not None and proc.poll() is None:
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            for proc in (relay_proc, watchdog_proc):
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            if overlay_path.exists():
                overlay_path.unlink()

        elapsed = round(time.monotonic() - started, 3)
        relay_data = (
            json.loads(relay_summary_path.read_text(encoding="utf-8"))
            if relay_summary_path.exists()
            else {}
        )
        wd_data = (
            json.loads(watchdog_report_path.read_text(encoding="utf-8"))
            if watchdog_report_path.exists()
            else {}
        )

        watchdog_trigger = wd_data.get("breach")
        if wd_data.get("termination_reason") == "SAFETY_STOP":
            term_reason = "SAFETY_STOP"
        elif terminated_flag.exists():
            term_reason = "ANALYST_TERMINATED"
        elif normal_timeout:
            term_reason = "TIMEOUT"
        elif relay_data.get("agent_silent"):
            term_reason = "AGENT_SILENT"
        elif relay_data.get("sample_signal") is not None:
            term_reason = "SAMPLE_CRASHED"
        elif relay_data.get("sample_exit_code") is not None:
            term_reason = "SAMPLE_EXITED"
        else:
            term_reason = "TIMEOUT"

        net_summary = HostPcapCapture.summarize_pcap(pcap_path) if cfg.capture_pcap else {}
        evasion_indicators = list(relay_data.get("evasion_indicators", []))

        return classify_coverage(
            job_id=cfg.job_id,
            platform=cfg.platform,
            duration_configured_s=float(effective_duration),
            duration_actual_s=elapsed,
            events_total=int(relay_data.get("events_total", 0)),
            events_lost=int(relay_data.get("events_lost", 0)),
            termination_reason=term_reason,
            exit_code=relay_data.get("sample_exit_code"),
            signal=relay_data.get("sample_signal"),
            watchdog_trigger=watchdog_trigger,
            evasion_indicators=evasion_indicators,
            pcap_path=str(pcap_path) if pcap_path.exists() else None,
            memory_dump_path=actual_memdump,
            network_summary=net_summary,
        )
