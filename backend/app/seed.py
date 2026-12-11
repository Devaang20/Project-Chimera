# Seed data: first-run users, policy v1, safety limits v1, example rules

from sqlalchemy import select

from . import config
from .database import SessionLocal
from .models import Policy, Rule, SafetyLimits, User
from .routers.policies import policy_hash
from .security import hash_password

EXAMPLE_RULES = {
    "NETWORK_CONFIRMED": """rule NETWORK_CONFIRMED {
  category: network
  severity: 0.7
  when:
    static.imports contains "connect"
    and exists event(type == "net.connect")
}""",
    "DROP_AND_EXECUTE": """rule DROP_AND_EXECUTE {
  category: dropper
  severity: 0.85
  when:
    exists event(type == "file.create") as f
    and exists event(type == "process.create" and details.exe == f.details.path)
}""",
}


def seed():
    db = SessionLocal()
    try:
        if db.scalar(select(User).limit(1)) is None:
            db.add(User(username="admin", password_hash=hash_password(config.SEED_ADMIN_PASSWORD), role="admin"))
            db.add(User(username="analyst", password_hash=hash_password(config.SEED_ANALYST_PASSWORD), role="analyst"))
        if db.scalar(select(Policy).limit(1)) is None:
            body = config.DEFAULT_POLICY_BODY
            db.add(Policy(version=1, body=body, policy_hash=policy_hash(body), is_active=True, created_by="system"))
        if db.scalar(select(SafetyLimits).limit(1)) is None:
            db.add(SafetyLimits(version=1, limits=config.DEFAULT_SAFETY_LIMITS, created_by="system"))
        if db.scalar(select(Rule).limit(1)) is None:
            for name, src in EXAMPLE_RULES.items():
                db.add(Rule(name=name, version=1, source_dsl=src, is_active=True, created_by="system"))
        db.commit()
    finally:
        db.close()
