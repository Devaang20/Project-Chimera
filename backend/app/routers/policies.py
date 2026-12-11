# Policy endpoints: versioned scoring policies

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit, config
from ..database import get_db
from ..models import Policy, User
from ..schemas import PolicyIn
from ..security import get_current_user, require_admin
from ..services.serialize import policy_to_dict

router = APIRouter(prefix="/api/policies", tags=["policies"])


def policy_hash(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _is_unit(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 1


def policy_errors(body: dict) -> list:
    errors = []
    for section, default in config.DEFAULT_POLICY_BODY.items():
        part = body.get(section)
        if not isinstance(part, dict):
            errors.append(f"{section}: missing or not an object")
            continue
        for key in default:
            if key not in part:
                errors.append(f"{section}.{key}: required")
            elif not _is_unit(part[key]):
                errors.append(f"{section}.{key}: must be a number between 0 and 1")
    if errors:
        return errors

    weights = body["confidence_weights"]
    if abs(sum(weights[k] for k in config.DEFAULT_POLICY_BODY["confidence_weights"]) - 1) > 0.01:
        errors.append("confidence_weights: must add up to 1")
    cut = body["cutoffs"]
    if not cut["benign_risk"] < cut["suspicious_risk"] < cut["malicious_risk"]:
        errors.append("cutoffs: must be ordered benign_risk < suspicious_risk < malicious_risk")
    if body["coverage_factors"]["FULL"] != 1:
        errors.append("coverage_factors.FULL: must be 1")
    return errors


def validate_body(body: dict):
    errors = policy_errors(body)
    if errors:
        raise HTTPException(422, "Invalid policy: " + "; ".join(errors))


def activate(db: Session, version: int):
    db.execute(update(Policy).values(is_active=False))
    db.execute(update(Policy).where(Policy.version == version).values(is_active=True))
    db.commit()


@router.get("")
def list_policies(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return [policy_to_dict(p) for p in db.scalars(select(Policy).order_by(Policy.version.desc()))]


@router.get("/active")
def active_policy(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    p = db.scalar(select(Policy).where(Policy.is_active.is_(True)))
    if p is None:
        raise HTTPException(404, "No active policy")
    return policy_to_dict(p)


@router.post("", status_code=201)
def create_policy(body: PolicyIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if body.activate and user.role != "admin":
        raise HTTPException(403, "Only admins can activate a policy")
    validate_body(body.body)
    current = db.scalar(select(Policy).where(Policy.is_active.is_(True)))
    version = (db.scalar(select(func.max(Policy.version))) or 0) + 1
    p = Policy(
        version=version,
        body=body.body,
        policy_hash=policy_hash(body.body),
        parent_version=current.version if current else None,
        created_by=user.username,
    )
    db.add(p)
    db.commit()
    if body.activate:
        activate(db, version)
    audit.record(db, user.username, user.role, "create_policy", details={"version": version, "activate": body.activate})
    db.refresh(p)
    return policy_to_dict(p)


@router.post("/calibrate")
def calibrate(admin: User = Depends(require_admin)):
    raise HTTPException(501, "Calibration is not implemented yet (Person 4: logistic-regression recalibration)")


@router.post("/{version}/activate")
def activate_policy(version: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.get(Policy, version) is None:
        raise HTTPException(404, "Policy version not found")
    activate(db, version)
    audit.record(db, admin.username, admin.role, "activate_policy", details={"version": version})
    return policy_to_dict(db.get(Policy, version))
