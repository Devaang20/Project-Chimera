"""Unit tests for CHIMERA coverage classification, safety clamping, and wire framing."""

from __future__ import annotations

import json
import struct

import pytest

from chimera_sandbox.controls import AdminSafetyLimits
from chimera_sandbox.coverage import CoverageOutcome, classify_coverage
from chimera_sandbox.vm_manager import encode_wire_frame


def test_admin_duration_clamping() -> None:
    limits = AdminSafetyLimits(max_duration_s=300)
    assert limits.clamp_duration(120) == 120
    assert limits.clamp_duration(36000) == 300  # 10-hour analyst request clamped to admin max
    with pytest.raises(ValueError):
        limits.clamp_duration(0)


def test_coverage_full_allows_likely_benign() -> None:
    res = classify_coverage(
        job_id="j_full",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=60.0,
        events_total=120,
        events_lost=0,
        termination_reason="TIMEOUT",
    )
    assert res.coverage == CoverageOutcome.FULL
    assert res.coverage_factor == 1.0
    assert res.allows_likely_benign() is True


def test_coverage_non_full_blocks_likely_benign() -> None:
    crashed = classify_coverage(
        job_id="j_crash",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=2.0,
        events_total=12,
        events_lost=0,
        termination_reason="SAMPLE_CRASHED",
        signal=11,  # SIGSEGV
    )
    assert crashed.coverage == CoverageOutcome.CRASHED
    assert crashed.coverage_factor == 0.5
    assert crashed.allows_likely_benign() is False

    evasive = classify_coverage(
        job_id="j_evade",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=3.0,
        events_total=15,
        events_lost=0,
        termination_reason="SAMPLE_EXITED",
        evasion_indicators=["cpuid_hypervisor_check", "dmi_vm_check"],
    )
    assert evasive.coverage == CoverageOutcome.EVASION_SUSPECTED
    assert evasive.coverage_factor == 0.3
    assert evasive.allows_likely_benign() is False

    stopped = classify_coverage(
        job_id="j_stop",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=15.0,
        events_total=500,
        events_lost=0,
        termination_reason="SAFETY_STOP",
        watchdog_trigger="packet_rate",
    )
    assert stopped.coverage == CoverageOutcome.SAFETY_STOPPED
    assert stopped.coverage_factor == 0.6
    assert stopped.allows_likely_benign() is False


def test_seq_gap_reduces_coverage_factor() -> None:
    res = classify_coverage(
        job_id="j_gaps",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=60.0,
        events_total=50,
        events_lost=50,
        termination_reason="TIMEOUT",
    )
    assert res.coverage == CoverageOutcome.FULL
    assert res.coverage_factor < 1.0


def test_wire_frame_encoding() -> None:
    raw = encode_wire_frame({"kind": "sample.exec", "job_id": "j_1", "args": []})
    length = struct.unpack(">I", raw[:4])[0]
    body = json.loads(raw[4:].decode("utf-8"))
    assert length == len(raw) - 4
    assert body["kind"] == "sample.exec"


def test_live_extend_and_analyst_terminate_coverage(tmp_path) -> None:
    from chimera_sandbox.controls import VMController

    run_dir = tmp_path / "j_ctrl"
    run_dir.mkdir()
    ctrl = VMController(AdminSafetyLimits(max_duration_s=180), work_root=tmp_path)

    ext = ctrl.extend("j_ctrl", 999)
    assert ext["effective_s"] == 180
    assert (run_dir / "deadline_s").read_text(encoding="utf-8") == "180"

    res = classify_coverage(
        job_id="j_ctrl",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=10.0,
        events_total=100,
        events_lost=0,
        termination_reason="ANALYST_TERMINATED",
    )
    assert res.coverage == CoverageOutcome.EXITED_EARLY
    assert res.allows_likely_benign() is False
