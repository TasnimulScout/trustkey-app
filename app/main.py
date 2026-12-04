import json, base64, secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy import desc
from passlib.context import CryptContext
from webauthn import (
    generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response
)
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement,
    PublicKeyCredentialDescriptor, AuthenticatorTransport
)
from .database import Base, engine, get_db
from .models import (Organization, User, Credential, Challenge, UserSession, LoginEvent,
                     RecoveryRequest, AccountLinkRequest, AuditLog)
from .schemas import RegisterIn, LoginIn, RecoveryIn, LinkIn, ReviewIn, PolicyIn
from .security import (hash_password, verify_password, create_session, current_user,
                       require_roles, digest)
from .risk import assess_login
from .config import APP_NAME, RP_ID, RP_NAME, ORIGIN, SESSION_HOURS

Base.metadata.create_all(bind=engine)
app = FastAPI(title=APP_NAME, version="1.0.0", description="TrustKey Passkey and Login Risk Assistant MVP")
static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")

def audit(db, user, action, resource_type, resource_id=None, details=None):
    db.add(AuditLog(tenant_id=user.tenant_id if user else "system",
                    actor_id=user.id if user else None, action=action,
                    resource_type=resource_type, resource_id=resource_id, details=details or {}))
    db.commit()

def user_payload(u):
    return {"id": u.id, "name": u.name, "email": u.email, "role": u.role,
            "tenant_id": u.tenant_id, "state": u.state}

def cookie(response, token):
    response.set_cookie("tk_session", token, httponly=True, samesite="lax",
                        secure=ORIGIN.startswith("https://"), max_age=SESSION_HOURS*3600, path="/")

@app.get("/", response_class=HTMLResponse)

def home():
    @app.get("/sw.js")
def service_worker():
    return Response(
        content=(static_dir / "sw.js").read_text(encoding="utf-8"),
        media_type="application/javascript"
    )
    return (static_dir / "index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health():
    return {"status": "ok", "product": APP_NAME, "webauthn": "enabled"}

@app.post("/api/auth/register")
def register(data: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = data.email.strip().lower()
    if db.query(User).filter_by(email=email).first():
        raise HTTPException(409, "Unable to create account with these details")
    org = db.query(Organization).first()
    if not org:
        org = Organization(name="TrustKey Demo Organization")
        db.add(org); db.commit(); db.refresh(org)
    u = User(tenant_id=org.id, name=data.name, email=email,
             password_hash=hash_password(data.password), role="user")
    db.add(u); db.commit(); db.refresh(u)
    token, _ = create_session(db, u, request, "password-demo")
    cookie(response, token)
    audit(db, u, "user.registered", "user", u.id)
    return {"user": user_payload(u)}

@app.post("/api/auth/login")
def login(data: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    u = db.query(User).filter_by(email=data.email.strip().lower()).first()
    # Uniform response reduces account enumeration.
    if not u or not verify_password(data.password, u.password_hash) or u.state != "active":
        raise HTTPException(401, "Invalid email or password")
    token, _ = create_session(db, u, request, "password-demo")
    assess_login(db, u.tenant_id, u.id, request.headers.get("user-agent", ""), "password-login")
    cookie(response, token)
    audit(db, u, "user.login", "session")
    return {"user": user_payload(u)}

@app.post("/api/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get("tk_session")
    if token:
        s = db.query(UserSession).filter_by(token_hash=digest(token), revoked_at=None).first()
        if s:
            s.revoked_at = datetime.now(timezone.utc); db.commit()
    response.delete_cookie("tk_session", path="/")
    return {"ok": True}

@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"user": user_payload(user)}

@app.post("/api/p70/passkey/register/options")
def passkey_register_options(user: User = Depends(current_user), db: Session = Depends(get_db)):
    existing = db.query(Credential).filter_by(user_id=user.id, revoked_at=None).all()
    options = generate_registration_options(
        rp_id=RP_ID, rp_name=RP_NAME, user_id=user.id.encode(),
        user_name=user.email, user_display_name=user.name,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64.urlsafe_b64decode(c.credential_id + "=="))
                             for c in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED
        )
    )
    challenge = options.challenge
    ch = Challenge(user_id=user.id, challenge=base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                   purpose="register", expires_at=datetime.now(timezone.utc)+timedelta(minutes=3))
    db.add(ch); db.commit()
    return {"challenge_id": ch.id, "publicKey": json.loads(options_to_json(options))}

@app.post("/api/p70/passkey/register/verify")
async def passkey_register_verify(payload: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ch = db.query(Challenge).filter_by(id=payload.get("challenge_id"), user_id=user.id,
                                       purpose="register", used=False).first()
    if not ch:
        raise HTTPException(400, "Challenge unavailable or already used")
    if ch.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(400, "Challenge expired")
    try:
        verification = verify_registration_response(
            credential=payload["credential"], expected_challenge=base64.urlsafe_b64decode(ch.challenge + "=="),
            expected_rp_id=RP_ID, expected_origin=ORIGIN, require_user_verification=True
        )
    except Exception:
        raise HTTPException(400, "Passkey verification failed")
    if db.query(Credential).filter_by(credential_id=verification.credential_id).first():
        raise HTTPException(409, "Credential already registered")
    cred = Credential(tenant_id=user.tenant_id, user_id=user.id,
        credential_id=base64.urlsafe_b64encode(verification.credential_id).decode().rstrip("="),
        public_key=base64.urlsafe_b64encode(verification.credential_public_key).decode().rstrip("="),
        sign_count=verification.sign_count,
        transports=(payload.get("credential", {}).get("response", {}).get("transports") or []))
    ch.used = True
    db.add(cred); db.commit()
    audit(db, user, "passkey.registered", "credential", cred.id)
    return {"ok": True, "credential_id": cred.id}

@app.post("/api/p70/passkey/login/options")
def passkey_login_options(data: dict, db: Session = Depends(get_db)):
    email = str(data.get("email", "")).strip().lower()
    user = db.query(User).filter_by(email=email, state="active").first()
    creds = db.query(Credential).filter_by(user_id=user.id, revoked_at=None).all() if user else []
    if not user or not creds:
        # Same status and message for unknown accounts and accounts without active passkeys.
        raise HTTPException(400, "Unable to start passkey login for these details")
    descriptors = []
    for c in creds:
        raw = base64.urlsafe_b64decode(c.credential_id + "==")
        descriptors.append(PublicKeyCredentialDescriptor(id=raw))
    options = generate_authentication_options(
        rp_id=RP_ID, allow_credentials=descriptors,
        user_verification=UserVerificationRequirement.REQUIRED
    )
    ch = Challenge(user_id=user.id,
        challenge=base64.urlsafe_b64encode(options.challenge).decode().rstrip("="),
        purpose="login", expires_at=datetime.now(timezone.utc)+timedelta(minutes=3))
    db.add(ch); db.commit()
    return {"challenge_id": ch.id, "publicKey": json.loads(options_to_json(options))}

@app.post("/api/p70/passkey/login/verify")
async def passkey_login_verify(payload: dict, request: Request, response: Response, db: Session = Depends(get_db)):
    ch = db.query(Challenge).filter_by(id=payload.get("challenge_id"), purpose="login", used=False).first()
    if not ch or ch.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(400, "Challenge unavailable or expired")
    user = db.query(User).filter_by(id=ch.user_id, state="active").first()
    credential_response = payload.get("credential", {})
    raw_id = credential_response.get("rawId") or credential_response.get("id")
    if not user or not raw_id:
        raise HTTPException(400, "Invalid credential response")
    raw_id_bytes = base64.urlsafe_b64decode(raw_id + "=" * (-len(raw_id) % 4))
    cred = db.query(Credential).filter_by(user_id=user.id,
        credential_id=base64.urlsafe_b64encode(raw_id_bytes).decode().rstrip("="),
        revoked_at=None).first()
    if not cred:
        raise HTTPException(401, "Credential not recognized")
    try:
        verification = verify_authentication_response(
            credential=credential_response,
            expected_challenge=base64.urlsafe_b64decode(ch.challenge + "=="),
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            credential_public_key=base64.urlsafe_b64decode(cred.public_key + "=="),
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True
        )
    except Exception:
        raise HTTPException(401, "Passkey authentication failed")
    # Counter handling is delegated to the maintained WebAuthn verifier/library.
    cred.sign_count = verification.new_sign_count
    ch.used = True
    db.commit()
    token, _ = create_session(db, user, request, "webauthn")
    assess_login(db, user.tenant_id, user.id, request.headers.get("user-agent", ""), "passkey-login")
    cookie(response, token)
    audit(db, user, "passkey.login", "session")
    return {"user": user_payload(user)}

@app.get("/api/p70/passkeys")
def list_passkeys(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Credential).filter_by(user_id=user.id, revoked_at=None).all()
    return [{"id": c.id, "device_name": c.device_name, "created_at": c.created_at.isoformat(),
             "sign_count": c.sign_count} for c in rows]

@app.delete("/api/p70/passkeys/{credential_id}")
def revoke_passkey(credential_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    c = db.query(Credential).filter_by(id=credential_id, user_id=user.id, revoked_at=None).first()
    if not c: raise HTTPException(404, "Passkey not found")
    c.revoked_at = datetime.now(timezone.utc); db.commit()
    audit(db, user, "passkey.revoked", "credential", c.id)
    return {"ok": True}

@app.get("/api/p70/sessions")
def sessions(user: User = Depends(current_user), request: Request = None, db: Session = Depends(get_db)):
    rows = db.query(UserSession).filter_by(user_id=user.id).order_by(desc(UserSession.created_at)).all()
    current_id = getattr(request.state, "session_id", None) if request else None
    return [{"id": s.id, "created_at": s.created_at.isoformat(), "expires_at": s.expires_at.isoformat(),
             "revoked": bool(s.revoked_at), "current": s.id == current_id, "source": s.source,
             "user_agent": s.user_agent} for s in rows]

@app.delete("/api/p70/sessions/{session_id}")
def revoke_session(session_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.query(UserSession).filter_by(id=session_id, user_id=user.id, tenant_id=user.tenant_id,
                                        revoked_at=None).first()
    if not s: raise HTTPException(404, "Session not found")
    s.revoked_at = datetime.now(timezone.utc); db.commit()
    audit(db, user, "session.revoked", "session", s.id)
    return {"ok": True}

@app.get("/api/p70/risk/events")
def risk_events(user: User = Depends(require_roles("identity_admin", "security_reviewer")),
                db: Session = Depends(get_db)):
    rows = db.query(LoginEvent).filter_by(tenant_id=user.tenant_id).order_by(desc(LoginEvent.created_at)).limit(100).all()
    return [{"id": e.id, "user_id": e.user_id, "event_type": e.event_type,
             "risk_score": e.risk_score, "risk_level": e.risk_level, "reasons": e.reasons,
             "synthetic": e.synthetic, "created_at": e.created_at.isoformat()} for e in rows]

@app.post("/api/p70/recovery")
def create_recovery(data: RecoveryIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    r = RecoveryRequest(tenant_id=user.tenant_id, user_id=user.id, reason=data.reason,
                        evidence_ref=data.evidence_ref)
    db.add(r); db.commit(); db.refresh(r)
    audit(db, user, "recovery.requested", "recovery", r.id)
    return {"id": r.id, "status": r.status}

@app.get("/api/p70/recovery")
def list_recovery(user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = db.query(RecoveryRequest).filter_by(tenant_id=user.tenant_id)
    if user.role == "user": q = q.filter_by(user_id=user.id)
    rows = q.order_by(desc(RecoveryRequest.created_at)).all()
    return [{"id": r.id, "user_id": r.user_id, "reason": r.reason, "status": r.status,
             "review_reason": r.review_reason, "version": r.version,
             "created_at": r.created_at.isoformat()} for r in rows]

@app.post("/api/p70/recovery/{request_id}/review")
def review_recovery(request_id: str, data: ReviewIn,
                    user: User = Depends(require_roles("identity_admin", "security_reviewer")),
                    db: Session = Depends(get_db)):
    r = db.query(RecoveryRequest).filter_by(id=request_id, tenant_id=user.tenant_id).first()
    if not r: raise HTTPException(404, "Request not found")
    if r.version != data.expected_version or r.status != "pending":
        raise HTTPException(409, "Request changed; refresh before reviewing")
    if data.decision not in ("approved", "rejected"): raise HTTPException(422, "Invalid decision")
    r.status, r.reviewed_by, r.review_reason = data.decision, user.id, data.reason
    r.version += 1
    if data.decision == "approved":
        # Approval does not itself prove identity; it triggers a controlled recovery decision.
        db.query(UserSession).filter_by(user_id=r.user_id, tenant_id=user.tenant_id, revoked_at=None).update(
            {"revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)
        db.query(Credential).filter_by(user_id=r.user_id, tenant_id=user.tenant_id, revoked_at=None).update(
            {"revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)
    db.commit()
    audit(db, user, "recovery.reviewed", "recovery", r.id, {"decision": data.decision})
    return {"id": r.id, "status": r.status, "version": r.version}

@app.post("/api/p70/account-links")
def create_link(data: LinkIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    target = data.target_email.strip().lower()
    if target == user.email: raise HTTPException(422, "Cannot link an account to itself")
    r = AccountLinkRequest(tenant_id=user.tenant_id, requester_id=user.id,
                           target_email=target, reason=data.reason)
    db.add(r); db.commit(); db.refresh(r)
    audit(db, user, "account_link.requested", "account_link", r.id)
    return {"id": r.id, "status": r.status}

@app.get("/api/p70/account-links")
def list_links(user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = db.query(AccountLinkRequest).filter_by(tenant_id=user.tenant_id)
    if user.role == "user": q = q.filter_by(requester_id=user.id)
    rows = q.order_by(desc(AccountLinkRequest.created_at)).all()
    return [{"id": r.id, "requester_id": r.requester_id, "target_email": r.target_email,
             "reason": r.reason, "status": r.status, "version": r.version,
             "created_at": r.created_at.isoformat()} for r in rows]

@app.post("/api/p70/account-links/{request_id}/review")
def review_link(request_id: str, data: ReviewIn,
                user: User = Depends(require_roles("identity_admin", "security_reviewer")),
                db: Session = Depends(get_db)):
    r = db.query(AccountLinkRequest).filter_by(id=request_id, tenant_id=user.tenant_id).first()
    if not r: raise HTTPException(404, "Request not found")
    if r.version != data.expected_version or r.status != "pending":
        raise HTTPException(409, "Request changed; refresh before reviewing")
    if data.decision not in ("approved", "rejected"): raise HTTPException(422, "Invalid decision")
    r.status, r.reviewed_by, r.review_reason = data.decision, user.id, data.reason
    r.version += 1; db.commit()
    audit(db, user, "account_link.reviewed", "account_link", r.id, {"decision": data.decision})
    return {"id": r.id, "status": r.status, "version": r.version}

@app.get("/api/p70/audit-logs")
def audit_logs(user: User = Depends(require_roles("identity_admin", "security_reviewer")),
               db: Session = Depends(get_db)):
    rows = db.query(AuditLog).filter_by(tenant_id=user.tenant_id).order_by(desc(AuditLog.created_at)).limit(200).all()
    return [{"id": a.id, "actor_id": a.actor_id, "action": a.action, "resource_type": a.resource_type,
             "resource_id": a.resource_id, "details": a.details, "created_at": a.created_at.isoformat()} for a in rows]

@app.get("/api/organization/policy")
def get_policy(user: User = Depends(require_roles("identity_admin")), db: Session = Depends(get_db)):
    org = db.query(Organization).filter_by(id=user.tenant_id).first()
    return org.policy

@app.patch("/api/organization/policy")
def update_policy(data: PolicyIn, user: User = Depends(require_roles("identity_admin")), db: Session = Depends(get_db)):
    org = db.query(Organization).filter_by(id=user.tenant_id).first()
    org.policy = data.model_dump()
    db.commit()
    audit(db, user, "organization.policy_updated", "organization", org.id)
    return org.policy

@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    users = db.query(User).filter_by(tenant_id=user.tenant_id).count()
    sessions_count = db.query(UserSession).filter_by(tenant_id=user.tenant_id, revoked_at=None).count()
    passkeys = db.query(Credential).filter_by(tenant_id=user.tenant_id, revoked_at=None).count()
    pending_recovery = db.query(RecoveryRequest).filter_by(tenant_id=user.tenant_id, status="pending").count()
    pending_links = db.query(AccountLinkRequest).filter_by(tenant_id=user.tenant_id, status="pending").count()
    high = db.query(LoginEvent).filter_by(tenant_id=user.tenant_id, risk_level="High").count()
    recent = db.query(LoginEvent).filter_by(tenant_id=user.tenant_id).order_by(desc(LoginEvent.created_at)).limit(6).all()
    return {"users": users, "active_sessions": sessions_count, "passkeys": passkeys,
            "pending_recovery": pending_recovery, "pending_links": pending_links, "high_risk_events": high,
            "recent_events": [{"event_type": e.event_type, "risk_level": e.risk_level,
                               "risk_score": e.risk_score, "synthetic": e.synthetic,
                               "created_at": e.created_at.isoformat()} for e in recent]}

@app.post("/api/demo/synthetic-event")
def synthetic_event(user: User = Depends(require_roles("identity_admin", "security_reviewer")), db: Session = Depends(get_db)):
    target = db.query(User).filter_by(tenant_id=user.tenant_id, role="user").first()
    if not target: raise HTTPException(404, "No demo user")
    e = assess_login(db, user.tenant_id, target.id, "headless demo synthetic client",
                     "synthetic-suspicious-login", synthetic=True, failed_count=4, new_device=True)
    audit(db, user, "demo.synthetic_event_created", "login_event", e.id)
    return {"id": e.id, "risk_score": e.risk_score, "risk_level": e.risk_level, "synthetic": True}
