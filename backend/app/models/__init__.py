"""Importa i modelli per rendere completa la metadata Alembic."""
from app.models.audit import (
    AuditAnchor,
    AuditCheckpoint,
    InvestigationActivity,
    OperationalLog,
    SecurityAuditEvent,
)
from app.models.classification import ClassificationEvent, ClassificationPolicy, ClassificationRecord
from app.models.auth_attempt import AuthAttemptBucket
from app.models.identity import User, UserEmail
from app.models.email_action_tokens import EmailActionToken
from app.models.evidence import (
    CustodyEvent,
    Evidence,
    EvidenceAcquisition,
    EvidenceAnnotation,
    EvidenceFile,
    EvidenceTransformation,
    EvidenceStorageWriteIntent,
    EvidenceValidation,
)
from app.models.graph import (
    Correlation,
    Entity,
    EntityAttribute,
    EntityResolutionEvent,
    Identifier,
    Observation,
    Relationship,
)
from app.models.investigations import Investigation, InvestigationParticipant
from app.models.investigation_teams import InvestigationTeam
from app.models.investigation_organization_shares import InvestigationOrganizationShare
from app.models.identity_security import (
    ExternalIdentityLink,
    UserCredential,
    UserMfaMethod,
    UserMfaRecoveryCode,
    UserRecoveryEvent,
    UserSession,
)
from app.models.modules import ModuleDefinition, ModuleVersion
from app.models.operations import (
    DeadLetterEvent, InboxMessage, Job, JobAttempt, OrganizationQuota, OutboxEvent, Worker, WorkerCredential,
)
from app.models.organizations import Installation, Membership, Organization
from app.models.invitations import InvestigationInvitation
from app.models.declassification import DeclassificationRequest
from app.models.retention import RetentionPolicy, LegalHold, DeletionRegistryEntry

__all__ = [
    "AuthAttemptBucket",
    "User",
    "UserEmail",
    "EmailActionToken",
    "UserCredential",
    "UserMfaMethod",
    "UserMfaRecoveryCode",
    "UserSession",
    "ExternalIdentityLink",
    "UserRecoveryEvent",
    "Installation",
    "Organization",
    "Membership",
    "Investigation",
    "InvestigationParticipant",
    "InvestigationTeam",
    "InvestigationOrganizationShare",
    "Evidence",
    "EvidenceAcquisition",
    "EvidenceFile",
    "EvidenceTransformation",
    "EvidenceStorageWriteIntent",
    "CustodyEvent",
    "EvidenceAnnotation",
    "EvidenceValidation",
    "Entity",
    "Observation",
    "Identifier",
    "EntityAttribute",
    "Relationship",
    "Correlation",
    "EntityResolutionEvent",
    "SecurityAuditEvent",
    "InvestigationActivity",
    "OperationalLog",
    "AuditCheckpoint",
    "AuditAnchor",
    "ClassificationPolicy",
    "ClassificationRecord",
    "ClassificationEvent",
    "Worker",
    "WorkerCredential",
    "Job",
    "JobAttempt",
    "OutboxEvent",
    "InboxMessage",
    "DeadLetterEvent",
    "OrganizationQuota",
    "ModuleDefinition",
    "ModuleVersion",
    "InvestigationInvitation",
    "DeclassificationRequest",
    "RetentionPolicy",
    "LegalHold",
    "DeletionRegistryEntry",
    "Team",
    "TeamMembership",
    "OrganizationInvitation",
]

from app.models.teams import Team, TeamMembership

from app.models.organization_invitations import OrganizationInvitation
