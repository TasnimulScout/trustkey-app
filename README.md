# TrustKey — Passkey & Login Risk Management

A runnable university-project MVP implementing WebAuthn passkey registration/authentication, bounded sessions, advisory login-risk analysis, account-linking requests, human-reviewed recovery, RBAC, tenant scoping, and audit events.

## Important scope and safety notes

- WebAuthn cryptographic verification is performed by the maintained `webauthn` Python package. Risk scoring is advisory only and never authenticates a user or approves recovery.
- The default database is SQLite for easy local demonstration. Set `DATABASE_URL` to PostgreSQL for a multi-user deployment.
- Local WebAuthn requires a secure context. `http://localhost` is generally treated as secure by browsers; use HTTPS for remote devices.
- The included seed/demo accounts use passwords for convenient role demonstrations. They are demo-only and must not be used in production.
- This is a development MVP, not a production security certification. Have the recovery policy, deployment, key custody, retention, and threat model independently reviewed before real organizational use.

## Requirements

- Python 3.11+
- A modern browser supporting WebAuthn/passkeys
- Optional: PostgreSQL

## Run locally

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
copy .env.example .env   # Windows
# cp .env.example .env   # macOS/Linux

python seed.py
uvicorn app.main:app --reload
```

Open http://localhost:8000

## Demo accounts

All demo passwords are `TrustKeyDemo!2026`:

| Role | Email |
|---|---|
| User | user@trustkey.local |
| Identity Administrator | admin@trustkey.local |
| Security Reviewer | reviewer@trustkey.local |

The seed script is idempotent for the demo organization/users. Change credentials before any shared demo.

## Demo walkthrough

1. Sign in as `user@trustkey.local`.
2. Open **Passkeys** and register a passkey using the browser/device prompt.
3. Sign out and use **Passkey login** to authenticate.
4. Open **Sessions** and revoke a session.
5. Sign in as `admin@trustkey.local`; inspect policy and account-linking requests.
6. Sign in as `reviewer@trustkey.local`; inspect risk events and review the seeded recovery request.
7. Open **Audit Log** to inspect recorded actions.

Seeded synthetic events are explicitly marked as synthetic. They are not evidence of real account compromise.

## Configuration

See `.env.example`. For WebAuthn, configure:
- `RP_ID=localhost`
- `RP_NAME=TrustKey Local`
- `ORIGIN=http://localhost:8000`

The origin must exactly match the browser origin. For HTTPS deployments, update all three accordingly.

## API overview

- `POST /api/auth/register` — demo account registration
- `POST /api/auth/login` — demo password login
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `POST /api/p70/passkey/register/options`
- `POST /api/p70/passkey/register/verify`
- `POST /api/p70/passkey/login/options`
- `POST /api/p70/passkey/login/verify`
- `GET /api/p70/passkeys`
- `DELETE /api/p70/passkeys/{credential_id}`
- `GET /api/p70/sessions`
- `DELETE /api/p70/sessions/{session_id}`
- `GET /api/p70/risk/events`
- `POST /api/p70/recovery`
- `GET /api/p70/recovery`
- `POST /api/p70/recovery/{request_id}/review`
- `POST /api/p70/account-links`
- `GET /api/p70/account-links`
- `POST /api/p70/account-links/{request_id}/review`
- `GET /api/p70/audit-logs`
- `GET /api/organization/policy`
- `PATCH /api/organization/policy`

Interactive API docs: http://localhost:8000/docs

## Architecture

```text
Browser
  ├── WebAuthn browser API
  └── TrustKey dashboard
        │
        ▼
FastAPI API ── RBAC + tenant checks
  ├── WebAuthn verifier (cryptographic)
  ├── Session service
  ├── Risk hints (advisory only)
  ├── Recovery/account-link review workflow
  └── Audit service
        │
        ▼
SQLAlchemy ── SQLite (default) / PostgreSQL (configured)
```

## Production hardening still required

- HTTPS, secure domain/RP configuration, reverse proxy and security headers.
- PostgreSQL with tenant-safe database constraints and backup/restore drills.
- External security review and reviewed recovery/evidence policy.
- Email/notification delivery integration.
- CSRF strategy appropriate to deployment, strict CORS, rate limiting at the edge.
- Secret manager, signing-key rotation, monitoring, retention/deletion policy.
- Formal threat model, load/race testing, and independently agreed numeric acceptance thresholds.
