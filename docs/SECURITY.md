# Security notes and threat model

## Current safeguards
- Request validation and bounded text fields
- Evidence uploads are limited to 25 MB per file
- Server-generated storage identifiers; original filenames are metadata only
- SHA-256 is calculated from uploaded bytes and can be recalculated for integrity checks
- CORS restricted to the local Vite development origins
- No secrets or credentials committed

## Important limitations
- No authentication or authorization: API endpoints are currently public to anyone who can reach the service.
- No tenant isolation or role-based access.
- Evidence files are stored locally under backend/storage/evidence; storage is not immutable and does not provide a verified chain of custody.
- Evidence metadata and file writes are not protected by an append-only audit log.
- SQLite and local evidence files have no built-in backup or encryption configuration.
- No MFA, SSO, rate limiting, CSRF strategy, secret manager or security monitoring.
- CORS and deployment settings require review before hosting.

## Safe use
Run only in a trusted development environment. The current upload feature is for local development and testing only. Do not upload real personal data, credentials, classified material or sensitive investigative evidence.

## Before production
Perform a threat model review, implement identity and access controls, enforce organization-level data isolation, encrypt data in transit and at rest, use managed secrets, add tamper-evident audit events and immutable evidence storage, define retention and deletion policies, test backups, scan dependencies and commission an independent security assessment.
