import hashlib, secrets
from datetime import datetime, timedelta, timezone
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from .database import get_db
from .models import User, UserSession
from .config import SECRET_KEY, SESSION_HOURS

pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd.hash(password)

def verify_password(password: str, hashed: str) -> bool:
    return pwd.verify(password, hashed)

def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def create_session(db: Session, user: User, request: Request, source="passkey"):
    raw = secrets.token_urlsafe(40)
    s = UserSession(
        tenant_id=user.tenant_id, user_id=user.id, token_hash=digest(raw),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS),
        user_agent=(request.headers.get("user-agent") or "Unknown")[:300], source=source
    )
    db.add(s)
    db.commit()
    return raw, s

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get("tk_session")
    if not token:
        raise HTTPException(401, "Authentication required")
    s = db.query(UserSession).filter_by(token_hash=digest(token), revoked_at=None).first()
    if not s:
        raise HTTPException(401, "Invalid or revoked session")
    expires = s.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(401, "Session expired")
    user = db.query(User).filter_by(id=s.user_id, tenant_id=s.tenant_id, state="active").first()
    if not user:
        raise HTTPException(401, "Account unavailable")
    request.state.session_id = s.id
    return user

def require_roles(*roles):
    def checker(user: User = Depends(current_user)):
        if user.role not in roles:
            raise HTTPException(403, "Insufficient permissions")
        return user
    return checker
