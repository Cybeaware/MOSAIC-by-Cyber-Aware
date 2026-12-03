# MOSAIC by Cyber Aware

**Modular OSINT, Security Analysis & Investigation Console**

MOSAIC is a dark-themed investigation workspace for organizing cases, evidence and analyst notes. This repository contains the first runnable MVP, designed for Web deployment and a future Windows desktop shell.

## MVP features
- Dark responsive dashboard
- Create and track investigations
- Upload evidence files (maximum 25 MB per file) to local storage
- Calculate SHA-256 automatically and verify stored-file integrity
- Download stored evidence files
- REST API built with FastAPI
- SQLite for local development
- Docker Compose quick start

## Quick start (API)
```bash
cd backend
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000/docs for the API.

## Quick start (Web)
```bash
cd frontend
npm install
npm run dev
```
The frontend expects the API at `http://127.0.0.1:8000`. Set `VITE_API_URL` to override it.

## Docker
From the repository root: `docker compose up --build`.

## Project layout
- `backend/` — FastAPI API and SQLite persistence
- `frontend/` — React + TypeScript + Vite dashboard
- `desktop/` — Windows desktop shell planning
- `docs/` — architecture and security notes

## Project documentation

- [Detailed specification index](docs/specification/README.md) — technical decomposition of all sections 1–26.
- [Detailed sections 1–10](docs/specification/sections-01-10-detailed.md).
- [Detailed sections 11–18](docs/specification/sections-11-18-detailed.md).
- [Detailed sections 19–26](docs/specification/sections-19-26-detailed.md).\n\n- [Requirements inventory](docs/requirements/requirements-inventory.md) — all 26 specification sections and implementation status.\n- [Target architecture](docs/architecture/architecture.md) — logical architecture and deployment profiles.\n- [Conceptual data model](docs/architecture/data-model.md) — domains, relationships and invariants.\n- [Threat model](docs/security/threat-model.md) — assets, trust boundaries and initial threats.\n- [Architecture decision register](docs/adr/README.md) — approved decisions, proposals and open items.\n- [Milestone roadmap](docs/roadmap/milestones.md) — integrated F0–F7 delivery plan.
- [Detailed specification index](docs/specification/README.md) — detailed requirements for sections 1–26.
- [PostgreSQL foundation](backend/README-POSTGRES.md) — F1 database migration status and local setup.\n\n## Security status
This is an early MVP, not a production-ready case-management system. Do not upload sensitive, classified, personal, or legally restricted data. Authentication, authorization, tenant isolation, hardened evidence storage, key management, backup/restore, and a tamper-evident audit trail must be implemented and independently reviewed before production use.

## Roadmap
1. Authentication, MFA and role-based access
2. Multi-tenant isolation and organization management
3. Immutable evidence storage and chain-of-custody events
4. Knowledge graph and entity resolution
5. Exportable investigation reports
6. Windows WebView2 desktop packaging
7. Automated tests, CI and security review

## License
No license has been granted yet. All rights reserved by the repository owner unless a license is added.
