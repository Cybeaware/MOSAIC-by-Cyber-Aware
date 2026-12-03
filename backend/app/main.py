from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

BASE_DIR = Path(__file__).resolve().parents[1]
engine = create_engine(f"sqlite:///{BASE_DIR / 'mosaic.db'}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False)

class Base(DeclarativeBase):
    pass

class Case(Base):
    __tablename__ = "cases"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    title: Mapped[str] = mapped_column(String(180))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="Open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(36), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    sha256_hash: Mapped[str] = mapped_column(String(64))
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)
app = FastAPI(title="MOSAIC API", version="0.1.0", description="Investigation and evidence management API")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"], allow_methods=["*"], allow_headers=["*"])

class CaseCreate(BaseModel):
    title: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=5000)

class CaseUpdate(BaseModel):
    status: str = Field(pattern="^(Open|In progress|Closed)$")

class EvidenceCreate(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    sha256_hash: str = Field(pattern="^[a-fA-F0-9]{64}$")
    notes: str = Field(default="", max_length=5000)

def serialize_case(c: Case):
    return {"id": c.id, "title": c.title, "description": c.description, "status": c.status, "created_at": c.created_at}

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "mosaic-api", "version": "0.1.0"}

@app.get("/api/cases")
def list_cases():
    with SessionLocal() as db:
        return [serialize_case(c) for c in db.scalars(select(Case).order_by(Case.created_at.desc())).all()]

@app.post("/api/cases", status_code=201)
def create_case(payload: CaseCreate):
    case = Case(id=str(uuid4()), title=payload.title, description=payload.description)
    with SessionLocal() as db:
        db.add(case)
        db.commit()
        db.refresh(case)
        return serialize_case(case)

@app.patch("/api/cases/{case_id}")
def update_case(case_id: str, payload: CaseUpdate):
    with SessionLocal() as db:
        case = db.get(Case, case_id)
        if not case:
            raise HTTPException(404, "Investigation not found")
        case.status = payload.status
        db.commit()
        db.refresh(case)
        return serialize_case(case)

@app.get("/api/cases/{case_id}/evidence")
def list_evidence(case_id: str):
    with SessionLocal() as db:
        if not db.get(Case, case_id):
            raise HTTPException(404, "Investigation not found")
        rows = db.scalars(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.created_at.desc())).all()
        return [{"id": e.id, "case_id": e.case_id, "filename": e.filename, "sha256_hash": e.sha256_hash, "notes": e.notes, "created_at": e.created_at} for e in rows]

@app.post("/api/cases/{case_id}/evidence", status_code=201)
def add_evidence(case_id: str, payload: EvidenceCreate):
    with SessionLocal() as db:
        if not db.get(Case, case_id):
            raise HTTPException(404, "Investigation not found")
        evidence = Evidence(id=str(uuid4()), case_id=case_id, filename=payload.filename, sha256_hash=payload.sha256_hash.lower(), notes=payload.notes)
        db.add(evidence)
        db.commit()
        return {"id": evidence.id, "case_id": case_id, "filename": evidence.filename, "sha256_hash": evidence.sha256_hash, "notes": evidence.notes, "created_at": evidence.created_at}

@app.get("/")
def root():
    return {"name": "MOSAIC by Cyber Aware", "docs": "/docs"}
