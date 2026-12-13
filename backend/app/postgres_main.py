"""Nuovo entrypoint PostgreSQL MOSAIC API v1.

Il precedente app.main resta disponibile per il prototipo SQLite fino al
completamento del passaggio frontend e della migrazione dei dati.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.auth import router as auth_router
from app.api.v1.mfa import router as mfa_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.investigations import router as investigations_router
from app.api.v1.evidence import router as evidence_router
from app.api.v1.graph import router as graph_router
from app.api.v1.modules import router as modules_router
from app.api.v1.workers import router as workers_router
from app.api.v1.jobs import router as jobs_router
from app.api.internal_worker import router as worker_internal_router
from app.api.v1.reports import router as reports_router
from app.api.v1.search import router as search_router
from app.api.v1.collaboration import router as collaboration_router
from app.api.v1.classification import router as classification_router
from app.api.v1.audit import router as audit_router
from app.api.v1.operations_admin import router as operations_admin_router
from app.api.v1.quotas import router as quotas_router
from app.api.v1.teams import router as teams_router
from app.api.v1.organization_invitations import router as organization_invitations_router
from app.api.v1.investigation_teams import router as investigation_teams_router
from app.api.v1.investigation_organizations import router as investigation_organizations_router
from app.api.v1.retention import router as retention_router


app = FastAPI(
    title="MOSAIC Intelligence Platform API",
    version="1.0.0-alpha",
    description="API PostgreSQL per MOSAIC. Release alpha in ambiente controllato.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-MOSAIC-Installation-ID", "Idempotency-Key"],
    expose_headers=["X-Content-SHA256", "Content-Disposition"],
)

app.include_router(auth_router)
app.include_router(mfa_router)
app.include_router(organizations_router)
app.include_router(investigations_router)
app.include_router(evidence_router)
app.include_router(graph_router)
app.include_router(modules_router)
app.include_router(workers_router)
app.include_router(jobs_router)
app.include_router(worker_internal_router)
app.include_router(reports_router)
app.include_router(search_router)
app.include_router(collaboration_router)
app.include_router(classification_router)
app.include_router(audit_router)
app.include_router(operations_admin_router)
app.include_router(quotas_router)
app.include_router(teams_router)
app.include_router(organization_invitations_router)
app.include_router(investigation_teams_router)
app.include_router(investigation_organizations_router)
app.include_router(retention_router)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "mosaic-postgresql-api", "version": "1.0.0-alpha"}


@app.get("/")
def root():
    return {"name": "MOSAIC by Cyber Aware", "docs": "/docs", "api": "/api/v1"}
