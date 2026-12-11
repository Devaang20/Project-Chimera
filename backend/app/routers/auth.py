# Auth endpoints: login, current user, create user

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..models import User
from ..schemas import LoginIn, UserCreateIn
from ..security import create_token, get_current_user, hash_password, require_admin, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == body.username))
    if user is None or not verify_password(body.password, user.password_hash):
        audit.record(db, body.username, "unknown", "login_failed")
        raise HTTPException(401, "Wrong username or password")
    audit.record(db, user.username, user.role, "login")
    return {"access_token": create_token(user), "token_type": "bearer", "role": user.role, "username": user.username}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role}


@router.post("/users", status_code=201)
def create_user(body: UserCreateIn, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "Username already exists")
    user = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    db.commit()
    audit.record(db, admin.username, admin.role, "create_user", details={"username": body.username, "role": body.role})
    return {"username": user.username, "role": user.role}
