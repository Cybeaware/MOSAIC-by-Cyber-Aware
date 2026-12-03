# Architecture (MVP)

## Components
- React + TypeScript + Vite: browser-based analyst interface.
- FastAPI: JSON API under /api.
- SQLAlchemy + SQLite: local persistence for investigations and evidence metadata.
- Windows desktop: planned WebView2 host that will load the web client.

## Data flow
The browser calls the API. The API validates request bodies with Pydantic and persists records through SQLAlchemy. Evidence entries currently store a filename, analyst-provided SHA-256 digest and notes; the MVP does not upload or preserve the underlying evidence file.

## Planned evolution
Move persistence to PostgreSQL, add a dedicated object-storage service, introduce organization-scoped authorization and isolate each tenant at the database and service layers.
