# Rule endpoints: versioned detection rules (stand-in validator)

import re

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..models import Rule, User
from ..schemas import BacktestIn, RuleCreateIn, RuleSourceIn
from ..security import get_current_user, require_admin
from ..services.serialize import rule_to_dict

router = APIRouter(prefix="/api/rules", tags=["rules"])

HEADER_RE = re.compile(r"^\s*rule\s+([A-Z][A-Z0-9_]*)(\s+v\d+)?\s*\{", re.M)


def validate_dsl(source: str) -> dict:
    match = HEADER_RE.search(source)
    if not match:
        return {"ok": False, "error": "Expected `rule NAME {` with NAME in UPPER_SNAKE_CASE", "line": 1, "col": 1, "name": None}
    depth = 0
    for line_no, line in enumerate(source.splitlines(), 1):
        for col, ch in enumerate(line, 1):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return {"ok": False, "error": "Unexpected `}`", "line": line_no, "col": col, "name": match.group(1)}
    if depth != 0:
        return {"ok": False, "error": "Missing closing `}`", "line": len(source.splitlines()), "col": 1, "name": match.group(1)}
    if "when:" not in source:
        return {"ok": False, "error": "Rule needs a `when:` section", "line": 1, "col": 1, "name": match.group(1)}
    return {"ok": True, "error": None, "line": None, "col": None, "name": match.group(1)}


def activate_rule(db: Session, name: str, version: int):
    db.execute(update(Rule).where(Rule.name == name).values(is_active=False))
    db.execute(update(Rule).where(Rule.name == name, Rule.version == version).values(is_active=True))
    db.commit()


@router.get("")
def list_rules(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return [rule_to_dict(r) for r in db.scalars(select(Rule).order_by(Rule.name, Rule.version.desc()))]


@router.post("/validate")
def validate(body: RuleSourceIn, user: User = Depends(get_current_user)):
    return validate_dsl(body.source_dsl)


@router.post("", status_code=201)
def create_rule(body: RuleCreateIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if body.activate and user.role != "admin":
        raise HTTPException(403, "Only admins can activate a rule")
    check = validate_dsl(body.source_dsl)
    if not check["ok"]:
        raise HTTPException(422, f"Line {check['line']}, col {check['col']}: {check['error']}")
    name = check["name"]
    version = (db.scalar(select(func.max(Rule.version)).where(Rule.name == name)) or 0) + 1
    rule = Rule(name=name, version=version, source_dsl=body.source_dsl, created_by=user.username)
    db.add(rule)
    db.commit()
    if body.activate:
        activate_rule(db, name, version)
    audit.record(db, user.username, user.role, "create_rule", details={"name": name, "version": version, "activate": body.activate})
    db.refresh(rule)
    return rule_to_dict(rule)


@router.post("/backtest")
def backtest(body: BacktestIn, user: User = Depends(get_current_user)):
    raise HTTPException(501, "Rule backtesting is not implemented yet (Person 4: needs the real rule evaluator)")


@router.post("/{name}/{version}/activate")
def activate(name: str, version: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(Rule).where(Rule.name == name, Rule.version == version)) is None:
        raise HTTPException(404, "Rule version not found")
    activate_rule(db, name, version)
    audit.record(db, admin.username, admin.role, "activate_rule", details={"name": name, "version": version})
    return rule_to_dict(db.scalar(select(Rule).where(Rule.name == name, Rule.version == version)))
