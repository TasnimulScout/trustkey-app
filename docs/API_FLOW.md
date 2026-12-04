# Core flows

## Passkey enrollment
Authenticated user → create options → one-use server challenge → browser WebAuthn create → server verifies expected challenge/RP ID/origin/user verification → store public key and credential metadata.

## Passkey login
Email identifier → server options and one-use challenge → browser WebAuthn get → server verifies signature and expected context → bounded session → advisory login event.

## Recovery
User request → pending state → authorized reviewer decision with expected version → approval revokes existing sessions and credentials → audit event.

## Risk
Login event context → transparent baseline → score + reason codes → reviewer dashboard. No risk output can create a session or approve recovery.
