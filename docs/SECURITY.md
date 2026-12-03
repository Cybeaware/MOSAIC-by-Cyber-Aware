# Security notes and threat model

## Current safeguards
- Request validation and bounded text fields
- SHA-256 digest format validation for evidence metadata
- CORS restricted to the local Vite development origin
- No secrets or credentials committed

## Important limitations
- No authentication or authorization: API endpoints are currently public to anyone who can reach the service.
- No tenant isolation or role-based access.
- Evidence is metadata only; no binary upload, immutable storage or verified chain of custody.
- SQLite database is local and has no built-in backup or encryption configuration.
- No append-only audit log, MFA, SSO, rate limiting, CSRF strategy, secret manager or security monitoring.
- CORS and deployment settings require review before hosting.

## Safe use
Run only in a trusted development environment. Bind the service behind an authenticated gateway before exposing it to a network. Never enter real personal data, credentials, classified material or sensitive investigative evidence.

## Before production
Perform a threat model review, implement identity and access controls, enforce organization-level data isolation, encrypt data in transit and at rest, use managed secrets, add tamper-evident audit events, define retention and deletion policies, test backups, scan dependencies and commission an independent security assessment.
