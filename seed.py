from app.database import Base, engine, SessionLocal
from app.models import Organization, User, RecoveryRequest, AccountLinkRequest, LoginEvent, AuditLog
from app.security import hash_password
from app.risk import assess_login

Base.metadata.create_all(bind=engine)
db = SessionLocal()
try:
    org = db.query(Organization).filter_by(name="TrustKey Demo Organization").first()
    if not org:
        org = Organization(name="TrustKey Demo Organization")
        db.add(org); db.commit(); db.refresh(org)
    demos = [
        ("Demo User", "user@trustkey.local", "user"),
        ("Identity Admin", "admin@trustkey.local", "identity_admin"),
        ("Security Reviewer", "reviewer@trustkey.local", "security_reviewer"),
    ]
    users = {}
    for name, email, role in demos:
        u = db.query(User).filter_by(email=email).first()
        if not u:
            u = User(tenant_id=org.id, name=name, email=email,
                     password_hash=hash_password("TrustKeyDemo!2026"), role=role)
            db.add(u); db.commit(); db.refresh(u)
        users[email] = u
    user = users["user@trustkey.local"]
    if not db.query(RecoveryRequest).filter_by(user_id=user.id).first():
        db.add(RecoveryRequest(tenant_id=org.id, user_id=user.id,
            reason="Demo request: user reports losing access to their primary device.",
            evidence_ref="synthetic-demo-evidence"))
    if not db.query(AccountLinkRequest).filter_by(requester_id=user.id).first():
        db.add(AccountLinkRequest(tenant_id=org.id, requester_id=user.id,
            target_email="alternate@example.test", reason="Demo account-link request for review."))
    db.commit()
    if db.query(LoginEvent).filter_by(tenant_id=org.id).count() == 0:
        assess_login(db, org.id, user.id, "Demo browser", "seeded-normal-login", synthetic=True)
        assess_login(db, org.id, user.id, "headless synthetic client", "seeded-suspicious-login",
                     synthetic=True, failed_count=4, new_device=True)
    print("Seed complete. Demo password: TrustKeyDemo!2026")
finally:
    db.close()
