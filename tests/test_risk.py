from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.database import Base
from app.models import Organization, User, LoginEvent
from app.security import hash_password
from app.risk import assess_login


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_risk_is_advisory_and_has_explanations():
    db = make_db()
    org = Organization(name="Test")
    db.add(org); db.commit(); db.refresh(org)
    user = User(tenant_id=org.id, name="Test User", email="test@example.test",
                password_hash=hash_password("test-password-123"), role="user")
    db.add(user); db.commit(); db.refresh(user)
    event = assess_login(db, org.id, user.id, "headless automation client",
                         synthetic=True, failed_count=4, new_device=True)
    assert event.risk_score >= 60
    assert event.risk_level == "High"
    assert event.reasons
    assert event.synthetic is True
    assert db.query(LoginEvent).count() == 1
    db.close()
