# Admin endpoints: safety limits and audit log

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..models import AuditEntry, SafetyLimits, User
from ..schemas import SafetyLimitsIn
from ..security import require_admin
from ..services.pipeline import active_limits

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/safety-limits")
def get_safety_limits(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return active_limits(db)


@router.put("/safety-limits")
def put_safety_limits(body: SafetyLimitsIn, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    version = (db.scalar(select(func.max(SafetyLimits.version))) or 0) + 1
    limits = body.model_dump()
    db.add(SafetyLimits(version=version, limits=limits, created_by=admin.username))
    db.commit()
    audit.record(db, admin.username, admin.role, "update_safety_limits", details={"version": version, **limits})
    return {"ok": True, "version": version, **limits}


@router.get("/audit")
def get_audit(limit: int = 100, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(min(limit, 1000)))
    return [audit.to_dict(r) for r in rows]


@router.get("/audit/verify")
def verify_audit(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return audit.verify(db)
