from datetime import datetime, timezone
from sqlalchemy.orm import Session
from .models import LoginEvent

def assess_login(db: Session, tenant_id: str, user_id: str, user_agent: str,
                 event_type="login", synthetic=False, failed_count=0, new_device=False):
    # Transparent advisory baseline. This is not an authentication decision.
    score, reasons = 0, []
    hour = datetime.now(timezone.utc).hour
    if hour < 5 or hour > 23:
        score += 15
        reasons.append("Login occurred during an unusual UTC hour")
    if new_device:
        score += 35
        reasons.append("Device/browser has not been seen in this demo context")
    if failed_count >= 3:
        score += 30
        reasons.append("Multiple recent failed attempts")
    ua = (user_agent or "").lower()
    if any(x in ua for x in ["curl", "python-requests", "headless"]):
        score += 25
        reasons.append("Automation-like user-agent indicator")
    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    if not reasons:
        reasons = ["No configured advisory indicators detected"]
    event = LoginEvent(tenant_id=tenant_id, user_id=user_id, event_type=event_type,
                       risk_score=score, risk_level=level, reasons=reasons, synthetic=synthetic)
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
