"""Nuovo entrypoint PostgreSQL MOSAIC API v1.

Il precedente app.main resta disponibile per il prototipo SQLite fino al
completamento del passaggio frontend e della migrazione dei dati.
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.auth import router as auth_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.investigations import router as investigations_router
from app.api.v1.evidence import router as evidence_router
from app.api.v1.graph import router as graph_router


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
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-MOSAIC-Installation-ID", "Idempotency-Key"],
)

app.include_router(auth_router)
app.include_router(organizations_router)
app.include_router(investigations_router)
app.include_router(evidence_router)
app.include_router(graph_router)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "mosaic-postgresql-api", "version": "1.0.0-alpha"}


@app.get("/")
def root():
    return {"name": "MOSAIC by Cyber Aware", "docs": "/docs", "api": "/api/v1"}
