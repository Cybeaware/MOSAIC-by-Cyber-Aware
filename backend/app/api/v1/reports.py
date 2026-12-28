"""Report strutturati ed export ZIP con manifest e hash."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import zipfile
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.api.v1.evidence import _custody_chain_integrity, _evidence_context, _order_custody_events, _transformation_lineage_integrity
from app.security.integrity import investigation_activity_body, verify_hash_chain
from app.models import (
    Correlation,
    Entity,
    Evidence,
    EvidenceAnnotation,
    EvidenceFile,
    EvidenceTransformation,
    CustodyEvent,
    EvidenceValidation,
    InvestigationActivity,
    InvestigationParticipant,
    Observation,
    Relationship,
)


router = APIRouter(tags=["Reporting"])


def _json_default(value):
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    return str(value)


def _ordered_custody_export(events: list, evidence_id: UUID) -> tuple[list, bool]:
    """Return hash-linked event order and fail closed on broken or unverifiable chains."""
    ordered, links_valid = _order_custody_events(events)
    if not links_valid:
        # Keep the recorded events visible for review, but never mark the chain valid.
        return events, False
    return ordered, _custody_chain_integrity(ordered, evidence_id)


def _activity_integrity_export(events: list) -> dict:
    """Expose the audit-chain verification result without implying historical completeness."""
    result = verify_hash_chain(events, investigation_activity_body)
    return {
        "valid": result.is_valid,
        "event_count": result.event_count,
        "verified_count": result.verified_count,
        "first_event_id": result.first_event_id,
        "last_event_id": result.last_event_id,
        "terminal_hash": result.terminal_hash,
        "findings": [
            {"code": item.code, "event_id": item.event_id, "description": item.description}
            for item in result.findings
        ],
        "limitations": [
            "La verifica riguarda soltanto gli eventi attualmente presenti nel database.",
            "Una catena valida non dimostra che tutti gli eventi storici siano stati registrati.",
            "Una catena hash non dimostra la veridicità del contenuto o l'autenticità della fonte.",
        ],
    }


def _build_provenance_index(report: dict) -> dict:
    """Build a stable, reference-only graph index for an investigation export."""
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}

    def add_node(node_id: str, node_type: str, **attributes) -> None:
        nodes.setdefault(node_id, {"id": node_id, "type": node_type, **attributes})

    def add_edge(source: str, target: str, relation: str, **attributes) -> None:
        key = (source, target, relation)
        edges.setdefault(key, {
            "source": source, "target": target, "relation": relation, **attributes
        })

    for evidence in report.get("evidence", []):
        evidence_node = f"evidence:{evidence['id']}"
        add_node(evidence_node, "evidence", title=evidence.get("title"))
        for file in evidence.get("files", []):
            file_node = f"file:{file['id']}"
            add_node(
                file_node, "evidence_file", role=file.get("role"),
                filename=file.get("filename"), sha256=file.get("content_hash"),
            )
            add_edge(evidence_node, file_node, "contains_file")
        for transform in evidence.get("transformations", []):
            input_node = f"file:{transform['input_file_id']}"
            output_node = f"file:{transform['output_file_id']}"
            add_node(input_node, "evidence_file")
            add_node(output_node, "evidence_file")
            add_edge(
                input_node, output_node, "transformed_into",
                tool=transform.get("tool_name"), tool_version=transform.get("tool_version"),
                configuration_sha256=transform.get("configuration_sha256"),
                execution_attestation=transform.get("execution_attestation"),
                runner_image_digest=transform.get("runner_image_digest"),
                write_intent_id=transform.get("write_intent_id"),
            )

    for entity in report.get("entities", []):
        add_node(
            f"entity:{entity['id']}", "entity",
            entity_type=entity.get("entity_type"),
            display_label=entity.get("display_label"),
            resolution_status=entity.get("resolution_status"),
        )

    for observation in report.get("observations", []):
        observation_node = f"observation:{observation['id']}"
        add_node(
            observation_node, "observation",
            observation_kind=observation.get("observation_kind"),
            confidence=observation.get("confidence"),
            source_reference=observation.get("source_reference"),
        )
        evidence_id = observation.get("evidence_id")
        entity_id = observation.get("entity_id")
        if evidence_id:
            add_edge(f"evidence:{evidence_id}", observation_node, "supports_observation")
        if entity_id:
            add_edge(observation_node, f"entity:{entity_id}", "describes_entity")

    for relationship in report.get("relationships", []):
        relationship_node = f"relationship:{relationship['id']}"
        add_node(
            relationship_node, "relationship",
            relationship_type=relationship.get("relationship_type"),
            verification_status=relationship.get("verification_status"),
            confidence=relationship.get("confidence"),
            provenance_reference=relationship.get("provenance_reference"),
        )
        add_edge(
            f"entity:{relationship['source_entity_id']}", relationship_node,
            "relationship_source",
        )
        add_edge(
            relationship_node, f"entity:{relationship['target_entity_id']}",
            "relationship_target",
        )

    for correlation in report.get("correlations", []):
        correlation_node = f"correlation:{correlation['id']}"
        add_node(
            correlation_node, "correlation",
            method=correlation.get("method"),
            score=correlation.get("score"),
            review_status=correlation.get("review_status"),
        )
        add_edge(
            f"entity:{correlation['source_entity_id']}", correlation_node,
            "correlation_source",
        )
        add_edge(
            correlation_node, f"entity:{correlation['candidate_entity_id']}",
            "correlation_candidate",
        )

    return {
        "version": "1.0",
        "nodes": sorted(nodes.values(), key=lambda item: item["id"]),
        "edges": sorted(
            edges.values(),
            key=lambda item: (item["source"], item["relation"], item["target"]),
        ),
        "summary": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "evidence_count": sum(1 for item in nodes.values() if item["type"] == "evidence"),
            "file_count": sum(1 for item in nodes.values() if item["type"] == "evidence_file"),
            "entity_count": sum(1 for item in nodes.values() if item["type"] == "entity"),
            "observation_count": sum(1 for item in nodes.values() if item["type"] == "observation"),
            "relationship_count": sum(1 for item in nodes.values() if item["type"] == "relationship"),
            "correlation_count": sum(1 for item in nodes.values() if item["type"] == "correlation"),
        },
    }


def _build_report(db: Session, actor: CurrentActor, investigation_id: str) -> dict:
    investigation, participant = _authorized_investigation(
        db, actor, investigation_id, "report.generate"
    )

    evidence_rows = db.scalars(
        select(Evidence).where(
            Evidence.investigation_id == investigation.id,
            Evidence.installation_id == actor.installation_id,
        ).order_by(Evidence.created_at)
    ).all()
    # Il report non deve esporre nemmeno i metadati dei reperti oltre la
    # clearance del richiedente; in caso di un reperto non leggibile, l'export
    # viene negato invece di produrre un report silenziosamente incompleto.
    for evidence_item in evidence_rows:
        _evidence_context(db, actor, str(evidence_item.id), "evidence.read")
    evidence_ids = [item.id for item in evidence_rows]
    files = db.scalars(
        select(EvidenceFile)
        .where(
            EvidenceFile.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceFile.installation_id == actor.installation_id,
        )
        .order_by(EvidenceFile.evidence_id, EvidenceFile.created_at, EvidenceFile.id)
    ).all()
    files_by_evidence = {}
    file_by_evidence = {}
    for evidence_file in files:
        files_by_evidence.setdefault(evidence_file.evidence_id, []).append(evidence_file)
        if evidence_file.file_role == "original":
            file_by_evidence[evidence_file.evidence_id] = evidence_file
    transformation_rows = db.scalars(
        select(EvidenceTransformation)
        .where(
            EvidenceTransformation.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceTransformation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceTransformation.evidence_id, EvidenceTransformation.created_at, EvidenceTransformation.id)
    ).all()
    transformations_by_evidence = {}
    for transformation in transformation_rows:
        transformations_by_evidence.setdefault(transformation.evidence_id, []).append(transformation)
    annotation_rows = db.scalars(
        select(EvidenceAnnotation)
        .where(
            EvidenceAnnotation.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceAnnotation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceAnnotation.created_at, EvidenceAnnotation.id)
    ).all()
    annotations_by_evidence = {}
    for annotation in annotation_rows:
        annotations_by_evidence.setdefault(annotation.evidence_id, []).append({
            "id": str(annotation.id),
            "type": annotation.annotation_type,
            "content": annotation.content,
            "actor_reference": annotation.actor_reference,
            "created_at": annotation.created_at,
        })
    custody_rows = db.scalars(
        select(CustodyEvent)
        .where(
            CustodyEvent.evidence_id.in_(evidence_ids) if evidence_ids else False,
            CustodyEvent.installation_id == actor.installation_id,
        )
        .order_by(CustodyEvent.evidence_id, CustodyEvent.occurred_at, CustodyEvent.id)
    ).all()
    custody_by_evidence = {}
    for event in custody_rows:
        custody_by_evidence.setdefault(event.evidence_id, []).append(event)
    custody_export_by_evidence = {
        item.id: _ordered_custody_export(custody_by_evidence.get(item.id, []), item.id)
        for item in evidence_rows
    }
    validation_rows = db.scalars(
        select(EvidenceValidation)
        .where(
            EvidenceValidation.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceValidation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceValidation.evidence_id, EvidenceValidation.validated_at, EvidenceValidation.id)
    ).all()
    validations_by_evidence = {}
    for validation in validation_rows:
        validations_by_evidence.setdefault(validation.evidence_id, []).append({
            "id": str(validation.id),
            "validator_reference": validation.validator_reference,
            "method": validation.method,
            "status": validation.validation_status,
            "validated_at": validation.validated_at,
            "notes": validation.notes,
        })

    entities = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        ).order_by(Entity.created_at)
    ).all()
    relationships = db.scalars(
        select(Relationship).where(
            Relationship.investigation_id == investigation.id,
            Relationship.installation_id == actor.installation_id,
        ).order_by(Relationship.created_at)
    ).all()
    observations = db.scalars(
        select(Observation).where(
            Observation.investigation_id == investigation.id,
            Observation.installation_id == actor.installation_id,
        ).order_by(Observation.observed_at)
    ).all()
    correlations = db.scalars(
        select(Correlation).where(
            Correlation.investigation_id == investigation.id,
            Correlation.installation_id == actor.installation_id,
        ).order_by(Correlation.created_at, Correlation.id)
    ).all()
    activity = db.scalars(
        select(InvestigationActivity).where(
            InvestigationActivity.investigation_id == investigation.id,
            InvestigationActivity.installation_id == actor.installation_id,
        ).order_by(InvestigationActivity.occurred_at, InvestigationActivity.id)
    ).all()
    activity_integrity = _activity_integrity_export(activity)

    report = {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": str(actor.user_id),
        "investigation": {
            "id": str(investigation.id),
            "organization_id": str(investigation.organization_id),
            "title": investigation.title,
            "description": investigation.description,
            "status": investigation.status,
            "classification_level": investigation.classification_level,
            "autonomy_mode": investigation.autonomy_mode,
            "version": investigation.version,
        },
        "exporting_role": participant.role_code,
        "evidence": [
            {
                "id": str(item.id),
                "title": item.title,
                "description": item.description,
                "status": item.status,
                "classification_level": item.classification_level,
                "created_at": item.created_at,
                "annotations": annotations_by_evidence.get(item.id, []),
                "custody_chain_integrity": {
                    "valid": custody_export_by_evidence[item.id][1],
                    "event_count": len(custody_by_evidence.get(item.id, [])),
                },
                "custody_events": [
                    {
                        "id": str(event.id),
                        "event_type": event.event_type,
                        "actor_type": event.actor_type,
                        "actor_reference": event.actor_reference,
                        "occurred_at": event.occurred_at,
                        "previous_hash": event.previous_hash,
                        "event_hash": event.event_hash,
                        "details": event.details,
                    }
                    for event in custody_export_by_evidence[item.id][0]
                ],
                "validations": validations_by_evidence.get(item.id, []),
                "files": [
                    {
                        "id": str(file.id),
                        "role": file.file_role,
                        "original_file_id": str(file.original_file_id) if file.original_file_id else None,
                        "filename": file.original_filename,
                        "version": file.version,
                        "size_bytes": file.size_bytes,
                        "hash_algorithm": file.hash_algorithm,
                        "content_hash": file.content_hash,
                        "created_at": file.created_at,
                        "storage_key_included": False,
                    }
                    for file in files_by_evidence.get(item.id, [])
                ],
                "transformation_lineage_integrity": _transformation_lineage_integrity(
                    files_by_evidence.get(item.id, []),
                    transformations_by_evidence.get(item.id, []),
                ),
                "transformations": [
                    {
                        "id": str(transformation.id),
                        "input_file_id": str(transformation.input_file_id),
                        "output_file_id": str(transformation.output_file_id),
                        "tool_name": transformation.tool_name,
                        "tool_version": transformation.tool_version,
                        "configuration_sha256": transformation.configuration_sha256,
                        "notes": transformation.notes,
                        "actor_reference": transformation.actor_reference,
                        "created_at": transformation.created_at,
                        "execution_attestation": transformation.execution_attestation,
                        "runner_image_digest": transformation.runner_image_digest,
                        "write_intent_id": str(transformation.write_intent_id) if transformation.write_intent_id else None,
                    }
                    for transformation in transformations_by_evidence.get(item.id, [])
                ],
                "original_file": (
                    {
                        "filename": file_by_evidence[item.id].original_filename,
                        "size_bytes": file_by_evidence[item.id].size_bytes,
                        "hash_algorithm": file_by_evidence[item.id].hash_algorithm,
                        "content_hash": file_by_evidence[item.id].content_hash,
                        "storage_key_included": False,
                    } if item.id in file_by_evidence else None
                ),
            }
            for item in evidence_rows
        ],
        "entities": [
            {
                "id": str(item.id),
                "entity_type": item.entity_type,
                "display_label": item.display_label,
                "resolution_status": item.resolution_status,
                "version": item.version,
            }
            for item in entities
        ],
        "relationships": [
            {
                "id": str(item.id),
                "source_entity_id": str(item.source_entity_id),
                "target_entity_id": str(item.target_entity_id),
                "relationship_type": item.relationship_type,
                "confidence": float(item.confidence),
                "verification_status": item.verification_status,
                "provenance_reference": item.provenance_reference,
                "valid_from": item.valid_from,
                "valid_to": item.valid_to,
            }
            for item in relationships
        ],
        "observations": [
            {
                "id": str(item.id),
                "entity_id": str(item.entity_id),
                "evidence_id": str(item.evidence_id),
                "observation_kind": item.observation_kind,
                "source_reference": item.source_reference,
                "observed_at": item.observed_at,
                "confidence": float(item.confidence),
                "value": item.value,
            }
            for item in observations
        ],
        "correlations": [
            {
                "id": str(item.id),
                "source_entity_id": str(item.source_entity_id),
                "candidate_entity_id": str(item.candidate_entity_id),
                "method": item.method,
                "model_version": item.model_version,
                "score": float(item.score),
                "review_status": item.review_status,
                "rationale": item.rationale,
                "created_at": item.created_at,
            }
            for item in correlations
        ],
        "activity_chain_integrity": activity_integrity,
        "activity": [
            {
                "id": str(item.id),
                "action": item.action,
                "actor_type": item.actor_type,
                "actor_reference": item.actor_reference,
                "occurred_at": item.occurred_at,
                "previous_hash": item.previous_hash,
                "event_hash": item.event_hash,
                "details": item.details,
            }
            for item in activity
        ],
        "limitations": [
            "L'export include metadati e hash, non i byte originali dei file.",
            "La presenza di un hash non dimostra l'autenticità della fonte o la veridicità del contenuto.",
            "Relazioni suggerite restano distinte da quelle verificate.",
            "Classificazione e scope dell'indagine sono preservati; non viene effettuata alcuna declassificazione.",
        ],
    }
    report["provenance_index"] = _build_provenance_index(report)
    return report


@router.get("/api/v1/investigations/{investigation_id}/report")
def get_report(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    return _build_report(db, actor, investigation_id)


def _build_export_zip(report: dict, investigation) -> tuple[io.BytesIO, str, str]:
    """Costruisce il pacchetto con manifest e impronte verificabili."""
    json_bytes = json.dumps(
        report, ensure_ascii=False, sort_keys=True, indent=2, default=_json_default
    ).encode("utf-8")
    evidence_manifest = {
        "manifest_version": "1.0",
        "investigation_id": str(investigation.id),
        "classification_level": investigation.classification_level,
        "correlation_summary": {
            "total": len(report.get("correlations", [])),
            "pending": sum(1 for item in report.get("correlations", []) if item["review_status"] == "pending"),
            "accepted": sum(1 for item in report.get("correlations", []) if item["review_status"] == "accepted"),
            "rejected": sum(1 for item in report.get("correlations", []) if item["review_status"] == "rejected"),
        },
        "audit_chain_integrity": {
            "valid": report.get("activity_chain_integrity", {}).get("valid"),
            "event_count": report.get("activity_chain_integrity", {}).get("event_count", 0),
            "verified_count": report.get("activity_chain_integrity", {}).get("verified_count", 0),
            "finding_count": len(report.get("activity_chain_integrity", {}).get("findings", [])),
        },
        "provenance_index": report.get("provenance_index", {}).get("summary", {}),
        "evidence": [
            {
                "evidence_id": item["id"],
                "title": item["title"],
                "status": item["status"],
                "classification_level": item["classification_level"],
                "original_file": item["original_file"],
                "annotation_count": len(item["annotations"]),
                "file_count": len(item.get("files", [])),
                "transformation_count": len(item.get("transformations", [])),
                "transformation_lineage_integrity_valid": item.get("transformation_lineage_integrity", {}).get("valid", False),
                "custody_event_count": item["custody_chain_integrity"]["event_count"],
                "custody_chain_integrity_valid": item["custody_chain_integrity"]["valid"],
                "validations": item["validations"],
            }
            for item in report["evidence"]
        ],
        "limitations": [
            "I byte dei file originali non sono inclusi in questo pacchetto.",
            "La verifica della genealogia controlla i riferimenti e gli hash registrati, non riesegue gli strumenti né certifica la trasformazione.",
            "La verifica della catena controlla gli hash degli eventi registrati, non autenticità o veridicità.",
            "Le annotazioni sono dichiarazioni attribuite agli attori, non fatti automaticamente verificati.",
        ],
    }
    evidence_manifest_bytes = json.dumps(
        evidence_manifest, ensure_ascii=False, sort_keys=True, indent=2, default=_json_default
    ).encode("utf-8")
    manifest = {
        "package_version": "1.1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "investigation_id": str(investigation.id),
        "classification_level": investigation.classification_level,
        "files": [
            {
                "path": "report.json",
                "size_bytes": len(json_bytes),
                "hash_algorithm": "sha256",
                "sha256": sha256(json_bytes).hexdigest(),
            },
            {
                "path": "evidence-manifest.json",
                "size_bytes": len(evidence_manifest_bytes),
                "hash_algorithm": "sha256",
                "sha256": sha256(evidence_manifest_bytes).hexdigest(),
            },
        ],
        "declassification_performed": False,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, indent=2
    ).encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.json", json_bytes)
        archive.writestr("evidence-manifest.json", evidence_manifest_bytes)
        archive.writestr("manifest.json", manifest_bytes)
    buffer.seek(0)
    return buffer, sha256(json_bytes).hexdigest(), sha256(manifest_bytes).hexdigest()


@router.post("/api/v1/investigations/{investigation_id}/report/export")
def export_report(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "report.export")
    report = _build_report(db, actor, investigation_id)
    buffer, report_hash, manifest_hash = _build_export_zip(report, investigation)

    _activity(db, investigation, str(actor.user_id), "report.exported", {
        "format": "mosaic-report-package-zip",
        "classification_level": investigation.classification_level,
        "manifest_sha256": manifest_hash,
        "report_sha256": report_hash,
    })
    db.commit()

    safe_id = str(investigation.id)
    return StreamingResponse(
        buffer,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="mosaic-report-{safe_id}.zip"',
            "X-MOSAIC-Classification": investigation.classification_level,
            "X-Report-SHA256": report_hash,
        },
    )


@router.post("/api/v1/investigations/{investigation_id}/report/export/{export_format}")
def export_report_document(
    investigation_id: str,
    export_format: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Esporta il report in PDF o DOCX, mantenendo classificazione e audit."""
    if export_format not in {"pdf", "docx"}:
        raise HTTPException(status_code=415, detail="Formato supportato: pdf, docx.")
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "report.export"
    )
    report = _build_report(db, actor, investigation_id)
    title = report["investigation"]["title"]
    sections = [
        ("Reperti ed evidenze", report["evidence"]),
        ("Entità", report["entities"]),
        ("Relazioni", report["relationships"]),
        ("Osservazioni", report["observations"]),
        ("Correlazioni e revisioni", report.get("correlations", [])),
        ("Attività", report["activity"]),
    ]

    buffer = io.BytesIO()
    if export_format == "pdf":
        from xml.sax.saxutils import escape as xml_escape
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether,
        )

        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            name="MosaicCover", parent=styles["Title"], alignment=TA_CENTER,
            fontSize=18, leading=22, spaceAfter=8 * mm,
        ))
        styles.add(ParagraphStyle(
            name="MosaicSmall", parent=styles["BodyText"], fontSize=8, leading=11,
        ))
        story = [
            Paragraph("MOSAIC Intelligence Platform", styles["MosaicCover"]),
            Paragraph("REPORT INVESTIGATIVO", styles["Heading1"]),
            Paragraph("CLASSIFICAZIONE: " + xml_escape(str(report["investigation"]["classification_level"]).upper()), styles["Heading2"]),
            Paragraph(xml_escape(str(title)), styles["Heading1"]),
            Paragraph("ID indagine: " + xml_escape(str(report["investigation"]["id"])), styles["BodyText"]),
            Paragraph("Generato (UTC): " + xml_escape(report["generated_at"]), styles["BodyText"]),
            Paragraph("Generato da: " + xml_escape(report["generated_by"]), styles["BodyText"]),
            Spacer(1, 5 * mm),
            Paragraph(xml_escape(str(report["investigation"].get("description") or "")), styles["BodyText"]),
            Spacer(1, 5 * mm),
        ]
        for section_title, records in sections:
            story.append(Paragraph(xml_escape(section_title), styles["Heading2"]))
            if not records:
                story.append(Paragraph("Nessun elemento registrato.", styles["BodyText"]))
            for index, record in enumerate(records, 1):
                story.append(Paragraph(f"{index}. " + xml_escape(str(record.get("title") or record.get("display_label") or record.get("relationship_type") or record.get("observation_kind") or record.get("action") or record.get("id"))), styles["Heading3"]))
                for key, value in record.items():
                    rendered = json.dumps(value, ensure_ascii=False, default=_json_default) if isinstance(value, (dict, list)) else str(value)
                    story.append(Paragraph(
                        f"<b>{xml_escape(str(key))}:</b> {xml_escape(rendered)}",
                        styles["MosaicSmall"],
                    ))
                story.append(Spacer(1, 2 * mm))
            story.append(Spacer(1, 3 * mm))

        story.append(Paragraph("Limiti e avvertenze", styles["Heading2"]))
        for limitation in report["limitations"]:
            story.append(Paragraph("• " + xml_escape(limitation), styles["MosaicSmall"]))
        doc = SimpleDocTemplate(
            buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
            topMargin=18 * mm, bottomMargin=18 * mm,
            title=f"MOSAIC - {title}", author="MOSAIC Intelligence Platform",
        )
        doc.build(story)
        media_type = "application/pdf"
    else:
        from docx import Document
        from docx.shared import Pt

        document = Document()
        document.add_heading("MOSAIC Intelligence Platform", 0)
        document.add_heading("Report investigativo", level=1)
        document.add_heading(str(title), level=1)
        document.add_paragraph(
            f"CLASSIFICAZIONE: {report['investigation']['classification_level'].upper()}"
        )
        document.add_paragraph(f"ID indagine: {report['investigation']['id']}")
        document.add_paragraph(f"Generato (UTC): {report['generated_at']}")
        document.add_paragraph(f"Generato da: {report['generated_by']}")
        document.add_paragraph(str(report["investigation"].get("description") or ""))
        for section_title, records in sections:
            document.add_heading(section_title, level=2)
            if not records:
                document.add_paragraph("Nessun elemento registrato.")
            for index, record in enumerate(records, 1):
                heading = (
                    record.get("title") or record.get("display_label")
                    or record.get("relationship_type") or record.get("observation_kind")
                    or record.get("action") or record.get("id")
                )
                document.add_heading(f"{index}. {heading}", level=3)
                for key, value in record.items():
                    rendered = json.dumps(value, ensure_ascii=False, default=_json_default) if isinstance(value, (dict, list)) else str(value)
                    paragraph = document.add_paragraph()
                    paragraph.add_run(f"{key}: ").bold = True
                    paragraph.add_run(rendered)
                    for run in paragraph.runs:
                        run.font.size = Pt(9)
        document.add_heading("Limiti e avvertenze", level=2)
        for limitation in report["limitations"]:
            document.add_paragraph(limitation, style="List Bullet")
        document.save(buffer)
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    buffer.seek(0)
    digest = sha256(buffer.getvalue()).hexdigest()
    _activity(db, investigation, str(actor.user_id), "report.exported", {
        "format": export_format,
        "classification_level": investigation.classification_level,
        "report_sha256": digest,
    })
    db.commit()
    return StreamingResponse(
        buffer,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="mosaic-report-{investigation.id}.{export_format}"',
            "X-MOSAIC-Classification": investigation.classification_level,
            "X-Report-SHA256": digest,
        },
    )
