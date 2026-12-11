# Job state machine: allowed state changes

from fastapi import HTTPException

TRANSITIONS = {
    "UPLOADED": {"QUEUED", "REJECTED"},
    "QUEUED": {"ANALYZING", "FAILED"},
    "ANALYZING": {"PAUSED", "SAFETY_STOPPED", "RUN_ENDED", "FAILED"},
    "PAUSED": {"ANALYZING", "RUN_ENDED", "FAILED"},
    "SAFETY_STOPPED": {"SCORING"},
    "RUN_ENDED": {"SCORING"},
    "SCORING": {"REPORTED", "FAILED"},
    "REPORTED": {"ARCHIVED", "RELABELED"},
    "ARCHIVED": {"RELABELED"},
    "RELABELED": {"RELABELED"},
    "REJECTED": set(),
    "FAILED": set(),
}

RUNNING_STATES = {"QUEUED", "ANALYZING", "PAUSED", "SCORING"}


def can_move(current: str, target: str) -> bool:
    return target in TRANSITIONS.get(current, set())


def move(job, target: str):
    if not can_move(job.state, target):
        raise HTTPException(409, f"Cannot move job from {job.state} to {target}")
    job.state = target
