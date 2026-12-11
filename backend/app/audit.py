# Audit log: hash-chained records and verification

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditEntry

GENESIS = "0" * 64


def _entry_hash(prev_hash: str, created_at: str, username: str, role: str, action: str, job_id, details: dict) -> str:
    body = json.dumps(
        {
            "prev_hash": prev_hash,
            "created_at": created_at,
            "username": username,
            "role": role,
            "action": action,
            "job_id": job_id,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(body.encode()).hexdigest()


def record(db: Session, username: str, role: str, action: str, job_id: str | None = None, details: dict | None = None):
    details = details or {}
    last = db.scalar(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1))
    prev_hash = last.entry_hash if last else GENESIS
    created_at = datetime.now(timezone.utc).isoformat()
    entry = AuditEntry(
        created_at=created_at,
        username=username,
        role=role,
        action=action,
        job_id=job_id,
        details=details,
        prev_hash=prev_hash,
        entry_hash=_entry_hash(prev_hash, created_at, username, role, action, job_id, details),
    )
    db.add(entry)
    db.commit()
    return entry


def verify(db: Session) -> dict:
    prev_hash = GENESIS
    count = 0
    for entry in db.scalars(select(AuditEntry).order_by(AuditEntry.id)):
        expected = _entry_hash(
            prev_hash, entry.created_at, entry.username, entry.role, entry.action, entry.job_id, entry.details
        )
        if entry.prev_hash != prev_hash or entry.entry_hash != expected:
            return {"valid": False, "checked": count, "error": f"Chain broken at entry {entry.id}"}
        prev_hash = entry.entry_hash
        count += 1
    return {"valid": True, "checked": count, "error": None}


def to_dict(entry: AuditEntry) -> dict:
    return {
        "id": entry.id,
        "created_at": entry.created_at,
        "ts": entry.created_at,
        "username": entry.username,
        "user": entry.username,
        "role": entry.role,
        "action": entry.action,
        "job_id": entry.job_id,
        "details": entry.details,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "hash": entry.entry_hash[:12] + "…",
    }
