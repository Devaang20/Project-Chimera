"""Coverage classification for CHIMERA dynamic analysis runs.

Implements the exact coverage outcomes and factors from the CHIMERA specification:
  - FULL (1.0): ran until timeout, normal activity
  - EXITED_EARLY (0.7): exited normally quickly
  - CRASHED (0.5): exception / segfault / fatal signal
  - STALLED (0.4): no meaningful activity (sleeping / silent)
  - EVASION_SUSPECTED (0.3): VM checks seen (cpuid, DMI/MAC/registry VM keys, long sleeps) then exit
  - SAFETY_STOPPED (0.6): killed by host Rust watchdog

Hard invariant: coverage != FULL => never LIKELY_BENIGN.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class CoverageOutcome(str, Enum):
    FULL = "FULL"
    EXITED_EARLY = "EXITED_EARLY"
    CRASHED = "CRASHED"
    STALLED = "STALLED"
    EVASION_SUSPECTED = "EVASION_SUSPECTED"
    SAFETY_STOPPED = "SAFETY_STOPPED"


COVERAGE_FACTORS: dict[CoverageOutcome, float] = {
    CoverageOutcome.FULL: 1.0,
    CoverageOutcome.EXITED_EARLY: 0.7,
    CoverageOutcome.CRASHED: 0.5,
    CoverageOutcome.STALLED: 0.4,
    CoverageOutcome.EVASION_SUSPECTED: 0.3,
    CoverageOutcome.SAFETY_STOPPED: 0.6,
}

# Fatal POSIX signals indicating a crash (SIGILL, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGSYS)
FATAL_CRASH_SIGNALS = {4, 6, 7, 8, 11, 31}

# Minimum fraction of configured duration expected for FULL coverage if process exits cleanly
EARLY_EXIT_RATIO = 0.25
MIN_EVENTS_FOR_ACTIVITY = 5


@dataclass
class RunResult:
    job_id: str
    platform: str
    coverage: CoverageOutcome
    coverage_factor: float
    termination_reason: str
    duration_configured_s: float
    duration_actual_s: float
    events_total: int
    events_lost: int
    evasion_indicators: list[str] = field(default_factory=list)
    exit_code: int | None = None
    signal: int | None = None
    watchdog_trigger: str | None = None
    pcap_path: str | None = None
    memory_dump_path: str | None = None
    network_summary: dict[str, Any] = field(default_factory=dict)

    def allows_likely_benign(self) -> bool:
        """Hard invariant: coverage != FULL => never LIKELY_BENIGN."""
        return self.coverage == CoverageOutcome.FULL

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["coverage"] = self.coverage.value
        return data


def classify_coverage(
    *,
    job_id: str,
    platform: str,
    duration_configured_s: float,
    duration_actual_s: float,
    events_total: int,
    events_lost: int,
    termination_reason: str,
    exit_code: int | None = None,
    signal: int | None = None,
    watchdog_trigger: str | None = None,
    evasion_indicators: list[str] | None = None,
    pcap_path: str | None = None,
    memory_dump_path: str | None = None,
    network_summary: dict[str, Any] | None = None,
) -> RunResult:
    """Determine coverage outcome and factor from dynamic run telemetry."""
    indicators = list(evasion_indicators or [])

    if termination_reason == "SAFETY_STOP" or watchdog_trigger is not None:
        outcome = CoverageOutcome.SAFETY_STOPPED
    elif indicators:
        outcome = CoverageOutcome.EVASION_SUSPECTED
    elif (
        termination_reason == "SAMPLE_CRASHED"
        or (signal is not None and signal in FATAL_CRASH_SIGNALS)
        or (exit_code is not None and exit_code < 0 and abs(exit_code) in FATAL_CRASH_SIGNALS)
    ):
        outcome = CoverageOutcome.CRASHED
    elif termination_reason == "AGENT_SILENT" or events_total < MIN_EVENTS_FOR_ACTIVITY:
        outcome = CoverageOutcome.STALLED
    elif termination_reason == "ANALYST_TERMINATED" or (
        termination_reason == "SAMPLE_EXITED"
        and duration_configured_s > 0
        and duration_actual_s < duration_configured_s * EARLY_EXIT_RATIO
    ):
        outcome = CoverageOutcome.EXITED_EARLY
    else:
        outcome = CoverageOutcome.FULL

    base_factor = COVERAGE_FACTORS[outcome]

    # Sequence gaps (dropped events) reduce effective coverage/confidence proportionally.
    if events_lost > 0 and (events_total + events_lost) > 0:
        loss_ratio = events_lost / (events_total + events_lost)
        factor = round(max(0.1, base_factor * (1.0 - 0.5 * loss_ratio)), 4)
    else:
        factor = base_factor

    return RunResult(
        job_id=job_id,
        platform=platform,
        coverage=outcome,
        coverage_factor=factor,
        termination_reason=termination_reason,
        duration_configured_s=duration_configured_s,
        duration_actual_s=duration_actual_s,
        exit_code=exit_code,
        signal=signal,
        events_total=events_total,
        events_lost=events_lost,
        watchdog_trigger=watchdog_trigger,
        evasion_indicators=indicators,
        pcap_path=pcap_path,
        memory_dump_path=memory_dump_path,
        network_summary=network_summary or {},
    )
