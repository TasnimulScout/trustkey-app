# TrustKey security architecture

## Trust boundaries

1. Browser WebAuthn API: creates registration and authentication credential responses.
2. API server: owns challenges, verifies WebAuthn responses, and creates sessions.
3. Database: stores public credential keys and credential metadata, never private passkey keys.
4. Risk baseline: receives minimized context and emits advisory signals only.
5. Human review: recovery and account-linking state transitions require authorized roles.

## Critical invariants

- A challenge is scoped to a user and purpose, expires after three minutes, and is marked used after successful verification.
- WebAuthn verifier checks expected challenge, RP ID, origin, signature, and required user verification.
- A failed cryptographic verification never creates an authenticated session.
- Risk scores do not alter WebAuthn verification outcomes.
- Recovery approval is role-gated and version-checked. Approval revokes sessions and credentials.
- User-facing session and credential queries are scoped to the authenticated user and tenant.
- Administrative review queries are scoped to the reviewer's tenant.
- Review operations use `expected_version` to reject stale decisions with HTTP 409.

## Limitations requiring review

The MVP uses a simple server-side cookie session token stored as a SHA-256 digest. For production, add CSRF protection, secure cookies behind HTTPS, session rotation, stronger rate limiting, and a managed secret store. The account-linking workflow records and reviews requests but does not merge identities. The recovery process revokes access after human approval but does not independently establish identity; organizations must define and review acceptable evidence and out-of-band verification.
