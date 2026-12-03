from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

BASE_DIR = Path(__file__).resolve().parents[1]
STORAGE_DIR = BASE_DIR / "storage" / "evidence"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
MAX_EVIDENCE_SIZE = 25 * 1024 * 1024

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
app = FastAPI(title="MOSAIC API", version="0.2.0", description="Investigation and evidence management API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:5174", "http://127.0.0.1:5174"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class CaseCreate(BaseModel):
    title: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=5000)

class CaseUpdate(BaseModel):
    status: str = Field(pattern="^(Open|In progress|Closed)$")

def serialize_case(c: Case):
    return {"id": c.id, "title": c.title, "description": c.description, "status": c.status, "created_at": c.created_at}

def serialize_evidence(e: Evidence):
    return {
        "id": e.id,
        "case_id": e.case_id,
        "filename": e.filename,
        "sha256_hash": e.sha256_hash,
        "notes": e.notes,
        "created_at": e.created_at,
    }

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "mosaic-api", "version": "0.2.0"}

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
        rows = db.scalars(
            select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.created_at.desc())
        ).all()
        return [serialize_evidence(e) for e in rows]

@app.post("/api/cases/{case_id}/evidence", status_code=201)
async def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    notes: str = Form(default="", max_length=5000),
):
    with SessionLocal() as db:
        if not db.get(Case, case_id):
            raise HTTPException(404, "Investigation not found")

    original_name = Path(file.filename or "evidence.bin").name
    if not original_name or len(original_name) > 255:
        raise HTTPException(400, "Invalid filename")

    evidence_id = str(uuid4())
    stored_path = STORAGE_DIR / f"{evidence_id}.bin"
    digest = sha256()
    size = 0

    try:
        with stored_path.open("wb") as destination:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_EVIDENCE_SIZE:
                    raise HTTPException(413, "File exceeds the 25 MB limit")
                digest.update(chunk)
                destination.write(chunk)
    except Exception:
        stored_path.unlink(missing_ok=True)
        raise
    finally:
        await file.close()

    evidence = Evidence(
        id=evidence_id,
        case_id=case_id,
        filename=original_name,
        sha256_hash=digest.hexdigest(),
        notes=notes,
    )
    try:
        with SessionLocal() as db:
            db.add(evidence)
            db.commit()
            db.refresh(evidence)
            return {**serialize_evidence(evidence), "size_bytes": size}
    except Exception:
        stored_path.unlink(missing_ok=True)
        raise

@app.get("/api/evidence/{evidence_id}/download")
def download_evidence(evidence_id: str):
    with SessionLocal() as db:
        evidence = db.get(Evidence, evidence_id)
        if not evidence:
            raise HTTPException(404, "Evidence not found")
        file_path = STORAGE_DIR / f"{evidence.id}.bin"
        if not file_path.is_file():
            raise HTTPException(404, "Evidence file is missing from storage")
        return FileResponse(
            path=file_path,
            media_type="application/octet-stream",
            filename=evidence.filename,
        )

@app.post("/api/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str):
    with SessionLocal() as db:
        evidence = db.get(Evidence, evidence_id)
        if not evidence:
            raise HTTPException(404, "Evidence not found")
        file_path = STORAGE_DIR / f"{evidence.id}.bin"
        if not file_path.is_file():
            raise HTTPException(404, "Evidence file is missing from storage")
        digest = sha256()
        with file_path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        actual_hash = digest.hexdigest()
        return {
            "evidence_id": evidence.id,
            "stored_sha256": evidence.sha256_hash,
            "computed_sha256": actual_hash,
            "matches": actual_hash == evidence.sha256_hash,
        }

@app.get("/")
def root():
    return {"name": "MOSAIC by Cyber Aware", "docs": "/docs"}
