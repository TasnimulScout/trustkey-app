from pydantic import BaseModel, EmailStr, Field

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str
    password: str = Field(min_length=10, max_length=128)

class LoginIn(BaseModel):
    email: str
    password: str

class RecoveryIn(BaseModel):
    reason: str = Field(min_length=10, max_length=2000)
    evidence_ref: str = Field(default="manual-review", max_length=255)

class LinkIn(BaseModel):
    target_email: str
    reason: str = Field(min_length=5, max_length=1000)

class ReviewIn(BaseModel):
    decision: str
    reason: str = Field(min_length=3, max_length=1000)
    expected_version: int

class PolicyIn(BaseModel):
    session_hours: int = Field(ge=1, le=72)
    step_up_on_high_risk: bool
    require_user_verification: bool
