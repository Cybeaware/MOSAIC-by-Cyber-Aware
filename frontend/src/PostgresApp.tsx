import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity, AlertTriangle, Archive, Bell, BookOpen, CheckCircle2, ChevronRight, CircleHelp,
  Copy, Cpu, Download, FileSearch, Fingerprint, FolderKanban, GitBranch, KeyRound,
  LayoutDashboard, LockKeyhole, LogOut, Plus, RefreshCw, RotateCcw, Search, ShieldCheck, Upload,
  Users, Workflow, X
} from 'lucide-react'
import './postgres.css'

const API = import.meta.env.VITE_MOSAIC_API_URL || 'http://127.0.0.1:8000'
const DEFAULT_INSTALLATION = import.meta.env.VITE_MOSAIC_INSTALLATION_ID || ''

type User = { id: string; display_name: string; email?: string; mfa_verified: boolean; mfa_recovery_used?: boolean }
type Organization = { id: string; name: string; slug: string; role?: string; clearance_level?: string }
type OrganizationMember = {
  user_id: string; role_code: string; clearance_level: string
  expires_at?: string | null; status: string
}
type TeamItem = {
  id: string; name: string; slug: string; description: string
  parent_team_id?: string | null; status: string
}
type TeamMemberItem = {
  user_id: string; role_code: string; status: string; expires_at?: string | null
}
type InvestigationTeamGrant = {
  team_id: string; team_name: string; role_code: string; status: string; expires_at?: string | null
}
type InvestigationOrganizationShare = {
  organization_id: string; organization_name: string; role_code: string; status: string; expires_at?: string | null
}
type OrganizationInvitationItem = {
  id: string; invited_user_id: string; role_code: string; status: string
  created_at: string; expires_at: string; accepted_at?: string | null; revoked_at?: string | null
}
type OrganizationQuota = {
  organization_id: string; source: string
  max_queued_jobs: number; max_concurrent_jobs: number; max_jobs_per_day: number
}
type Investigation = {
  id: string; organization_id: string; title: string; description: string
  status: string; autonomy_mode: string; classification_level: string
  version: number; created_at: string; role?: string
}
type EvidenceItem = {
  id: string; title: string; description: string; status: string
  classification_level: string; created_at: string; filename?: string
  size_bytes?: number; sha256?: string; storage_backend?: 'filesystem' | 's3' | null
}
type StorageRecoveryCandidate = {
  intent_id: string; evidence_id: string; source_file_id: string; output_file_id: string
  storage_backend: 'filesystem' | 's3'; storage_key: string; expected_sha256: string
  expected_size_bytes: number; tool_name: string; tool_version: string; created_at: string
  status: string
}
type EntityItem = {
  id: string; entity_type: string; display_label: string
  resolution_status: string; version: number
}
type RelationshipItem = {
  id: string; source_entity_id: string; target_entity_id: string
  relationship_type: string; confidence: number; verification_status: string
}
type GraphCorrelationItem = { id: string; source_entity_id: string; candidate_entity_id: string; method: string; score: number; review_status: string; rationale: string }
type TemporalCorrelationItem = { entity: EntityItem; score: number; closest_delta_seconds: number; matching_observation_pairs: number; rationale: string; method: string }
type ModuleItem = {
  id: string; module_key: string; display_name: string; category: string
  description: string; version: string; version_id: string; version_status: string
  timeout_seconds: number
}
type JobItem = {
  id: string; investigation_id: string; status: string; attempt_count: number
  timeout_seconds: number; created_at: string; completed_at?: string | null
  latest_attempt?: { attempt_number: number; status: string; error_code?: string | null; output_hash?: string | null; output?: Record<string, unknown> | null }
}
type WorkerItem = {
  id: string; name: string; version: string; region: string; status: string
  last_heartbeat_at?: string | null; capacity_cpu: number; capacity_memory_mb: number
}
type ParticipantItem = {
  user_id: string; display_name: string; role_code: string; status: string
  expires_at?: string | null; joined_at?: string | null
}
type InvitationItem = {
  id: string; invited_user_id: string; role_code: string; status: string
  created_at: string; expires_at: string; accepted_at?: string | null; revoked_at?: string | null
}
type ClassificationRequestItem = {
  request_id: string; resource_type: string; resource_id: string
  current_level: string; requested_level: string; requester_id: string
  reason: string; status: string; approver_id?: string | null
  approval_reference?: string | null; decision_reason?: string | null; created_at: string
}
type ClassificationSnapshot = {
  investigation: { id: string; classification_level: string }
  evidence: Array<{ id: string; title: string; classification_level: string }>
  policy_version: string
}
type DeadLetterItem = {
  id: string; outbox_event_id: string; event_type: string; payload_hash: string | null
  attempt_count: number; failed_at: string; error_code: string
  resolved_at?: string | null; resolution_reference?: string | null
}
type AuditCheckpointItem = {
  id: string; sequence_number: number; first_event_id: string; last_event_id: string
  event_count: number; merkle_root: string; previous_checkpoint_hash?: string | null
  checkpoint_hash: string; signature_base64url: string; status: string; created_at: string
  public_key_base64url?: string; external_anchor_status?: string
}
type CheckpointVerification = {
  checkpoint_id: string; sequence_number: number; event_count: number
  coverage_valid: boolean; previous_checkpoint_valid: boolean; merkle_root_valid: boolean
  checkpoint_hash_valid: boolean; signature_valid: boolean; is_valid: boolean
  computed_merkle_root?: string | null; stored_merkle_root: string
  checkpoint_hash: string; signature_base64url: string; external_anchor_status: string
  limitations: string[]
}
type AuditPublicKey = {
  algorithm: string; public_key_base64url: string; key_id: string; purpose: string
}
type ProvenanceNode = {
  id: string; type: string; title?: string; role?: string; filename?: string
  sha256?: string; entity_type?: string; display_label?: string
  resolution_status?: string; observation_kind?: string; confidence?: number
  source_reference?: string; relationship_type?: string; verification_status?: string
  method?: string; score?: number; review_status?: string
  created_at?: string; execution_attestation?: string
}
type ProvenanceEdge = {
  source: string; target: string; relation: string; tool?: string
  tool_version?: string; configuration_sha256?: string
}
type ProvenanceIndex = {
  version: string; nodes: ProvenanceNode[]; edges: ProvenanceEdge[]
  summary: Record<string, number>
}
type InvestigationReport = {
  investigation: { id: string; title: string; status: string; classification_level: string }
  provenance_index: ProvenanceIndex
}
type IntegrityReport = {
  chain_type: string
  scope: Record<string, string>
  event_count: number
  verified_count: number
  is_valid: boolean
  first_event_id?: string | null
  last_event_id?: string | null
  terminal_hash?: string | null
  findings: Array<{ code: string; event_id?: string | null; description: string }>
  limitations: string[]
}
type SearchResults = {
  query: string; investigation_id: string; limit_per_category: number
  results: {
    entities: Array<{ id: string; type: string; label: string; resolution_status: string }>
    evidence: Array<{ id: string; title: string; status: string; classification_level: string }>
    relationships: Array<{ id: string; type: string; verification_status: string }>
    observations: Array<{ id: string; source_reference: string; observation_kind: string; observed_at: string }>
  }
}
type ApiOptions = { method?: string; body?: BodyInit | null; headers?: Record<string, string> }

function formatDate(value: string) {
  return new Date(value).toLocaleString('it-IT')
}

function formatSize(bytes?: number) {
  if (bytes === undefined) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

export default function PostgresApp() {
  const [installationId, setInstallationId] = useState(DEFAULT_INSTALLATION)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [authMode, setAuthMode] = useState<'login' | 'register' | 'forgot' | 'verify' | 'reset'>('login')
  const [registrationName, setRegistrationName] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [resetPassword, setResetPassword] = useState('')
  const [confirmResetPassword, setConfirmResetPassword] = useState('')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmNewPassword, setConfirmNewPassword] = useState('')
  const [totpSecret, setTotpSecret] = useState('')
  const [totpUri, setTotpUri] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [totpConfigured, setTotpConfigured] = useState(false)
  const [totpRequired, setTotpRequired] = useState(false)
  const [mfaEnrollmentRequired, setMfaEnrollmentRequired] = useState(false)
  const [mfaRecoveryUsed, setMfaRecoveryUsed] = useState(false)
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [otp, setOtp] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')
  const [token, setToken] = useState('')
  const [user, setUser] = useState<User | null>(null)
  const [organizations, setOrganizations] = useState<Organization[]>([])
  const [selectedOrganizationId, setSelectedOrganizationId] = useState('')
  const [organizationMembers, setOrganizationMembers] = useState<OrganizationMember[]>([])
  const [teams, setTeams] = useState<TeamItem[]>([])
  const [teamMembers, setTeamMembers] = useState<TeamMemberItem[]>([])
  const [investigationTeamGrants, setInvestigationTeamGrants] = useState<InvestigationTeamGrant[]>([])
  const [investigationOrganizationShares, setInvestigationOrganizationShares] = useState<InvestigationOrganizationShare[]>([])
  const [shareOrganizationId, setShareOrganizationId] = useState('')
  const [shareOrganizationRole, setShareOrganizationRole] = useState('viewer')
  const [shareOrganizationExpiry, setShareOrganizationExpiry] = useState('')
  const [grantTeamId, setGrantTeamId] = useState('')
  const [grantTeamRole, setGrantTeamRole] = useState('viewer')
  const [grantTeamExpiry, setGrantTeamExpiry] = useState('')
  const [selectedTeamId, setSelectedTeamId] = useState('')
  const [teamName, setTeamName] = useState('')
  const [teamDescription, setTeamDescription] = useState('')
  const [teamParentId, setTeamParentId] = useState('')
  const [teamMemberUserId, setTeamMemberUserId] = useState('')
  const [teamMemberRole, setTeamMemberRole] = useState('member')
  const [organizationInvitations, setOrganizationInvitations] = useState<OrganizationInvitationItem[]>([])
  const [organizationQuota, setOrganizationQuota] = useState<OrganizationQuota | null>(null)
  const [quotaReason, setQuotaReason] = useState('')
  const [organizationInviteEmail, setOrganizationInviteEmail] = useState('')
  const [organizationInviteRole, setOrganizationInviteRole] = useState('viewer')
  const [organizationInviteExpiry, setOrganizationInviteExpiry] = useState(() => new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString().slice(0, 16))
  const [acceptOrganizationInviteToken, setAcceptOrganizationInviteToken] = useState('')
  const [membershipRole, setMembershipRole] = useState('operator')
  const [membershipStatus, setMembershipStatus] = useState('active')
  const [membershipReason, setMembershipReason] = useState('')
  const [membershipExpiry, setMembershipExpiry] = useState('')
  const [targetMemberUserId, setTargetMemberUserId] = useState('')
  const [targetClearance, setTargetClearance] = useState('internal')
  const [clearanceReason, setClearanceReason] = useState('')
  const [investigations, setInvestigations] = useState<Investigation[]>([])
  const [selectedInvestigationId, setSelectedInvestigationId] = useState('')
  const [evidence, setEvidence] = useState<EvidenceItem[]>([])
  const [provenanceEvidenceId, setProvenanceEvidenceId] = useState('')
  const [evidenceProvenance, setEvidenceProvenance] = useState<Record<string, unknown> | null>(null)
  const [evidenceAnnotations, setEvidenceAnnotations] = useState<Array<{id:string;annotation_type:string;content:string;actor_reference:string;created_at:string}>>([])
  const [annotationType, setAnnotationType] = useState('fact')
  const [annotationContent, setAnnotationContent] = useState('')
  const [derivativeSourceFileId, setDerivativeSourceFileId] = useState('')
  const [derivativeToolName, setDerivativeToolName] = useState('')
  const [derivativeToolVersion, setDerivativeToolVersion] = useState('')
  const [derivativeConfigurationHash, setDerivativeConfigurationHash] = useState('')
  const [derivativeConfigurationJson, setDerivativeConfigurationJson] = useState('{}')
  const [derivativeNotes, setDerivativeNotes] = useState('')
  const [derivativeFile, setDerivativeFile] = useState<File | null>(null)
  const [derivativeSubmitting, setDerivativeSubmitting] = useState(false)
  const [storageRecoveryCandidates, setStorageRecoveryCandidates] = useState<StorageRecoveryCandidate[]>([])
  const [selectedRecoveryIntentId, setSelectedRecoveryIntentId] = useState('')
  const [recoveryStorageVersionId, setRecoveryStorageVersionId] = useState('')
  const [recoveryNotes, setRecoveryNotes] = useState('')
  const [recoveryBusy, setRecoveryBusy] = useState(false)
  const [entities, setEntities] = useState<EntityItem[]>([])
  const [relationships, setRelationships] = useState<RelationshipItem[]>([])
  const [selectedGraphEntityId, setSelectedGraphEntityId] = useState('')
  const [graphCorrelations, setGraphCorrelations] = useState<GraphCorrelationItem[]>([])
  const [temporalCorrelations, setTemporalCorrelations] = useState<TemporalCorrelationItem[]>([])
  const [mergeTargetEntityId, setMergeTargetEntityId] = useState('')
  const [mergeReason, setMergeReason] = useState('')
  const [resolutionHistory, setResolutionHistory] = useState<Array<{id:string;operation:string;actor_reference:string;occurred_at:string;details:Record<string, unknown>;event_hash:string}>>([])
  const [auditEvents, setAuditEvents] = useState<Array<{id:string;actor_type:string;actor_reference:string;action:string;result:string;occurred_at:string;details:Record<string,unknown>;event_hash:string}>>([])
  const [auditEventTotal, setAuditEventTotal] = useState(0)
  const [auditEventOffset, setAuditEventOffset] = useState(0)
  const [auditIntegrity, setAuditIntegrity] = useState<Record<string, unknown> | null>(null)
  const [auditIntegrityBusy, setAuditIntegrityBusy] = useState(false)
  const [entityDetail, setEntityDetail] = useState<{identifiers:Array<{id:string;identifier_type:string;value:string;provenance_reference:string}>;attributes:Array<{id:string;attribute_key:string;value:unknown;provenance_reference:string}>;observations:Array<{id:string;evidence_id:string;observation_kind:string;observed_at:string;confidence:number;value:unknown;source_reference:string}>} | null>(null)
  const [splitIdentifierIds, setSplitIdentifierIds] = useState<string[]>([])
  const [splitAttributeIds, setSplitAttributeIds] = useState<string[]>([])
  const [splitObservationIds, setSplitObservationIds] = useState<string[]>([])
  const [splitLabel, setSplitLabel] = useState('')
  const [splitReason, setSplitReason] = useState('')
  const [newIdentifierType, setNewIdentifierType] = useState('username')
  const [newIdentifierValue, setNewIdentifierValue] = useState('')
  const [newIdentifierProvenance, setNewIdentifierProvenance] = useState('')
  const [newAttributeKey, setNewAttributeKey] = useState('')
  const [newAttributeValue, setNewAttributeValue] = useState('')
  const [newAttributeProvenance, setNewAttributeProvenance] = useState('')
  const [observationEvidenceId, setObservationEvidenceId] = useState('')
  const [observationKind, setObservationKind] = useState<'raw' | 'interpretation' | 'suggestion'>('raw')
  const [observationValue, setObservationValue] = useState('')
  const [observationSource, setObservationSource] = useState('')
  const [observationConfidence, setObservationConfidence] = useState('1')
  const [observationDate, setObservationDate] = useState('')
  const [identifierSearchValue, setIdentifierSearchValue] = useState('')
  const [identifierSearchType, setIdentifierSearchType] = useState('')
  const [identifierSearchResults, setIdentifierSearchResults] = useState<Array<{identifier_id:string;identifier_type:string;value:string;provenance_reference:string;entity:EntityItem}>>([])
  const [identifierSearchCount, setIdentifierSearchCount] = useState<number | null>(null)
  const [relationshipReviewNote, setRelationshipReviewNote] = useState('')

  const [temporalWindowHours, setTemporalWindowHours] = useState('24')
  const [graphAnalysisBusy, setGraphAnalysisBusy] = useState(false)
  const [modules, setModules] = useState<ModuleItem[]>([])
  const [jobs, setJobs] = useState<JobItem[]>([])
  const [promotionEvidenceId, setPromotionEvidenceId] = useState('')
  const [workers, setWorkers] = useState<WorkerItem[]>([])
  const [selectedModuleKey, setSelectedModuleKey] = useState('')
  const [moduleText, setModuleText] = useState('')
  const [workerName, setWorkerName] = useState('local-worker-1')
  const [workerToken, setWorkerToken] = useState('')
  const [workerId, setWorkerId] = useState('')
  const [participants, setParticipants] = useState<ParticipantItem[]>([])
  const [invitations, setInvitations] = useState<InvitationItem[]>([])
  const [invitationEmail, setInvitationEmail] = useState('')
  const [invitationRole, setInvitationRole] = useState('viewer')
  const [invitationExpiry, setInvitationExpiry] = useState(() => new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString().slice(0, 16))
  const [invitationToken, setInvitationToken] = useState('')
  const [acceptInvitationToken, setAcceptInvitationToken] = useState('')
  const [classification, setClassification] = useState<ClassificationSnapshot | null>(null)
  const [declassificationRequests, setDeclassificationRequests] = useState<ClassificationRequestItem[]>([])
  const [classificationTarget, setClassificationTarget] = useState('confidential')
  const [classificationEvidenceId, setClassificationEvidenceId] = useState('')
  const [declassificationResourceType, setDeclassificationResourceType] = useState('investigation')
  const [declassificationResourceId, setDeclassificationResourceId] = useState('')
  const [declassificationTarget, setDeclassificationTarget] = useState('internal')
  const [declassificationReason, setDeclassificationReason] = useState('')
  const [approvalReference, setApprovalReference] = useState('')
  const [decisionReason, setDecisionReason] = useState('')
  const [searchText, setSearchText] = useState('')
  const [searchResults, setSearchResults] = useState<SearchResults | null>(null)
  const [investigationReport, setInvestigationReport] = useState<InvestigationReport | null>(null)
  const [provenanceBusy, setProvenanceBusy] = useState(false)
  const [provenanceSelectedEvidenceId, setProvenanceSelectedEvidenceId] = useState('')
  const [auditType, setAuditType] = useState('investigation')
  const [auditEvidenceId, setAuditEvidenceId] = useState('')
  const [auditReport, setAuditReport] = useState<IntegrityReport | null>(null)
  const [auditBusy, setAuditBusy] = useState(false)
  const [auditCheckpoints, setAuditCheckpoints] = useState<AuditCheckpointItem[]>([])
  const [auditCheckpointVerification, setAuditCheckpointVerification] = useState<CheckpointVerification | null>(null)
  const [auditCheckpointBusy, setAuditCheckpointBusy] = useState(false)
  const [auditPublicKey, setAuditPublicKey] = useState<AuditPublicKey | null>(null)
  const [deadLetters, setDeadLetters] = useState<DeadLetterItem[]>([])
  const [deadLettersBusy, setDeadLettersBusy] = useState(false)
  const [deadLetterResolutionReference, setDeadLetterResolutionReference] = useState('')
  const [view, setView] = useState('Overview')
  const [query, setQuery] = useState('')
  const [modal, setModal] = useState(false)
  const [newTitle, setNewTitle] = useState('')
  const [newDescription, setNewDescription] = useState('')
  const [newOrganization, setNewOrganization] = useState('')
  const [autonomy, setAutonomy] = useState('manual')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [evidenceNotes, setEvidenceNotes] = useState('')
  const [entityType, setEntityType] = useState('person')
  const [entityLabel, setEntityLabel] = useState('')
  const [relationshipSource, setRelationshipSource] = useState('')
  const [relationshipTarget, setRelationshipTarget] = useState('')
  const [relationshipType, setRelationshipType] = useState('associated_with')
  const [relationshipConfidence, setRelationshipConfidence] = useState('0.5')
  const [relationshipProvenance, setRelationshipProvenance] = useState('')
  const [busy, setBusy] = useState(false)
  const [apiOnline, setApiOnline] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [retentionPolicies, setRetentionPolicies] = useState<Array<{id:string;scope_type:string;data_category:string;retention_days:number|null;enabled:boolean;reason:string}>>([])
  const [legalHolds, setLegalHolds] = useState<Array<{id:string;scope_type:string;scope_id:string;reason:string;status:string;created_at:string}>>([])
  const [deletionEntries, setDeletionEntries] = useState<Array<{id:string;target_type:string;target_id:string;due_at:string;status:string;reason:string}>>([])
  const [retentionCategory, setRetentionCategory] = useState('evidence_original')
  const [retentionDays, setRetentionDays] = useState('365')
  const [retentionReason, setRetentionReason] = useState('')
  const [holdReason, setHoldReason] = useState('')

  useEffect(() => {
    const params = new URLSearchParams(window.location.hash.replace(/^#/, ''))
    const action = params.get('mosaic_action')
    const actionToken = params.get('token') || ''
    const queryInstallation = params.get('installation_id') || ''
    if (queryInstallation) setInstallationId(queryInstallation)
    if (action === 'verify_email' && actionToken) {
      setResetToken(actionToken)
      setAuthMode('verify')
      setNotice('Conferma il tuo indirizzo email per attivare l’account.')
    } else if (action === 'reset_password' && actionToken) {
      setResetToken(actionToken)
      setAuthMode('reset')
      setNotice('Scegli una nuova password per il tuo account.')
    } else if (action === 'accept_organization_invitation' && actionToken) {
      setAcceptOrganizationInviteToken(actionToken)
      setNotice('Invito organizzativo ricevuto. Accedi con l’account destinatario, poi conferma l’accettazione nella sezione Organizzazione.')
    }
    if (action) window.history.replaceState({}, '', window.location.pathname)
  }, [])

  const selectedInvestigation = useMemo(
    () => investigations.find(item => item.id === selectedInvestigationId) || null,
    [investigations, selectedInvestigationId]
  )

  const api = useCallback(async <T,>(path: string, options: ApiOptions = {}): Promise<T> => {
    const headers: Record<string, string> = {
      'X-MOSAIC-Installation-ID': installationId.trim(),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {})
    }
    const response = await fetch(API + path, {
      method: options.method || 'GET',
      headers,
      body: options.body
    })
    if (!response.ok) {
      let detail = `Richiesta non riuscita (${response.status})`
      try {
        const payload = await response.json()
        if (typeof payload.detail === 'string') detail = payload.detail
      } catch { /* risposta non JSON */ }
      if (response.status === 401 && token) {
        setToken('')
        setUser(null)
      }
      throw new Error(detail)
    }
    if (response.status === 204) return undefined as T
    return response.json() as Promise<T>
  }, [installationId, token])

  const loadWorkspace = useCallback(async () => {
    if (!token || !installationId.trim()) return
    setBusy(true)
    try {
      const [profile, orgs, items, moduleItems] = await Promise.all([
        api<User>('/api/v1/auth/me'),
        api<Organization[]>('/api/v1/organizations'),
        api<Investigation[]>('/api/v1/investigations'),
        api<ModuleItem[]>('/api/v1/modules')
      ])
      setUser(profile)
      setOrganizations(orgs)
      setSelectedOrganizationId(current => orgs.some(item => item.id === current) ? current : (orgs[0]?.id || ''))
      setInvestigations(items)
      setModules(moduleItems)
      setSelectedModuleKey(current => current || moduleItems[0]?.module_key || '')
      setSelectedInvestigationId(current => current || items[0]?.id || '')
      setApiOnline(true)
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile caricare il workspace.')
      setApiOnline(false)
    } finally { setBusy(false) }
  }, [api, installationId, token])

  useEffect(() => {
    if (token && !mfaEnrollmentRequired) void loadWorkspace()
  }, [token, mfaEnrollmentRequired, loadWorkspace])

  const loadInvestigationData = useCallback(async (id: string) => {
    setAuditEvents([])
    setAuditEventTotal(0)
    setAuditEventOffset(0)
    setAuditIntegrity(null)
    if (!id || !token) {
      setEvidence([])
      setEntities([])
      setRelationships([])
      setSelectedGraphEntityId('')
      setGraphCorrelations([])
      setTemporalCorrelations([])
      return
    }
    try {
      const [proofs, graph, jobItems] = await Promise.all([
        api<EvidenceItem[]>(`/api/v1/investigations/${id}/evidence`),
        api<{ entities: EntityItem[]; relationships: RelationshipItem[] }>(`/api/v1/investigations/${id}/graph`),
        api<JobItem[]>(`/api/v1/investigations/${id}/jobs`)
      ])
      setEvidence(proofs)
      setPromotionEvidenceId(current => proofs.some(item => item.id === current) ? current : '')
      setEntities(graph.entities)
      setSelectedGraphEntityId(current => graph.entities.some(item => item.id === current) ? current : (graph.entities[0]?.id || ''))
      setRelationships(graph.relationships)
      setGraphCorrelations([])
      setTemporalCorrelations([])
      setJobs(jobItems)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore nel caricamento dell’indagine.')
    }
  }, [api, token])

  useEffect(() => {
    if (selectedInvestigationId && token) void loadInvestigationData(selectedInvestigationId)
  }, [selectedInvestigationId, token, loadInvestigationData])

  async function publicAuthRequest<T>(path: string, payload: Record<string, string>): Promise<T> {
    if (!installationId.trim()) throw new Error('Inserisci l’ID installazione.')
    const response = await fetch(API + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-MOSAIC-Installation-ID': installationId.trim() },
      body: JSON.stringify(payload)
    })
    const result = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(typeof result.detail === 'string' ? result.detail : 'Richiesta non riuscita.')
    return result as T
  }

  async function submitRegistration(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      const result = await publicAuthRequest<{ message: string }>('/api/v1/auth/register', {
        display_name: registrationName.trim(), email: email.trim(), password
      })
      setPassword(''); setAuthMode('login'); setNotice(result.message)
    } catch (e) { setError(e instanceof Error ? e.message : 'Registrazione non riuscita.') }
    finally { setBusy(false) }
  }

  async function submitForgotPassword(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      const result = await publicAuthRequest<{ message: string }>('/api/v1/auth/password/forgot', { email: email.trim() })
      setAuthMode('login'); setNotice(result.message)
    } catch (e) { setError(e instanceof Error ? e.message : 'Richiesta non riuscita.') }
    finally { setBusy(false) }
  }

  async function resendVerification() {
    setBusy(true); setError(''); setNotice('')
    try {
      const result = await publicAuthRequest<{ message: string }>('/api/v1/auth/resend-verification', { email: email.trim() })
      setNotice(result.message)
    } catch (e) { setError(e instanceof Error ? e.message : 'Invio non riuscito.') }
    finally { setBusy(false) }
  }

  async function submitEmailVerification() {
    setBusy(true); setError(''); setNotice('')
    try {
      const result = await publicAuthRequest<{ message: string }>('/api/v1/auth/verify-email', { token: resetToken })
      setResetToken(''); setAuthMode('login'); setNotice(result.message)
    } catch (e) { setError(e instanceof Error ? e.message : 'Verifica email non riuscita.') }
    finally { setBusy(false) }
  }

  async function submitPasswordReset(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      if (resetPassword !== confirmResetPassword) throw new Error('Le password non coincidono.')
      await publicAuthRequest<{ status: string }>('/api/v1/auth/password/reset', {
        token: resetToken, new_password: resetPassword
      })
      setResetToken(''); setResetPassword(''); setConfirmResetPassword('')
      setAuthMode('login'); setNotice('Password aggiornata. Accedi con la nuova password e completa MFA se richiesto.')
    } catch (e) { setError(e instanceof Error ? e.message : 'Reimpostazione non riuscita.') }
    finally { setBusy(false) }
  }

  async function login(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setNotice('')
    try {
      if (!installationId.trim()) throw new Error('Inserisci l’ID installazione fornito durante il bootstrap.')
      const response = await fetch(API + '/api/v1/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-MOSAIC-Installation-ID': installationId.trim()
        },
        body: JSON.stringify({ email, password, otp: otp.trim() || undefined, recovery_code: recoveryCode.trim() || undefined })
      })
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Accesso non riuscito.')
      setToken(payload.access_token)
      setUser(payload.user)
      setTotpConfigured(Boolean(payload.mfa_verified && !payload.mfa_recovery_used))
      setPassword('')
      setOtp('')
      setRecoveryCode('')
      setMfaRecoveryUsed(Boolean(payload.mfa_recovery_used))
      setMfaEnrollmentRequired(Boolean(payload.mfa_enrollment_required || payload.mfa_recovery_used))
      setTotpRequired(Boolean(payload.mfa_enrollment_required || payload.mfa_recovery_used))
      if (payload.mfa_recovery_used) { setView('Account Security'); setTotpConfigured(false); setTotpRequired(true) }
      if (payload.mfa_enrollment_required) { setView('Account Security'); setTotpRequired(true) }
      setNotice('Accesso effettuato. La sessione resta in memoria nel browser e termina quando esci o ricarichi la pagina.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore durante l’accesso.')
    } finally { setBusy(false) }
  }

  async function logout() {
    try { await api<void>('/api/v1/auth/logout', { method: 'POST' }) } catch { /* revoca server-side può già essere avvenuta */ }
    setToken('')
    setUser(null)
    setWorkerToken('')
    setInvitationToken('')
    setAcceptInvitationToken('')
    setAcceptOrganizationInviteToken('')
    setOrganizations([])
    setInvestigations([])
    setEvidence([])
    setEntities([])
    setRelationships([])
    setSelectedInvestigationId('')
    setView('Overview')
    setNotice('Sessione terminata.')
  }

  async function loadTotpStatus() {
    try {
      const status = await api<{ configured: boolean; pending: boolean; required: boolean; session_mfa_verified: boolean; recovery_reenrollment_required: boolean }>('/api/v1/auth/mfa/totp/status')
      setTotpConfigured(status.configured)
      setTotpRequired(status.required)
      setMfaRecoveryUsed(status.recovery_reenrollment_required)
    } catch (e) { setError(e instanceof Error ? e.message : 'Impossibile leggere lo stato MFA.') }
  }

  async function startTotpEnrollment() {
    setBusy(true); setError(''); setTotpSecret(''); setTotpUri(''); setTotpConfigured(false)
    try {
      const result = await api<{ status: string; secret: string; otpauth_uri: string }>('/api/v1/auth/mfa/totp/enroll', { method: 'POST' })
      setTotpSecret(result.secret); setTotpUri(result.otpauth_uri)
      setNotice('Configurazione avviata. Aggiungi il segreto alla tua app di autenticazione e conferma con il codice generato.')
      await loadTotpStatus()
    } catch (e) { setError(e instanceof Error ? e.message : 'Avvio configurazione MFA non riuscito.') }
    finally { setBusy(false) }
  }

  async function verifyTotpEnrollment(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      const result = await api<{ status: string; mfa_verified: boolean; recovery_codes: string[] }>('/api/v1/auth/mfa/totp/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: totpCode }) })
      setTotpConfigured(true); setTotpSecret(''); setTotpUri(''); setTotpCode('')
      setRecoveryCodes(result.recovery_codes)
      setMfaRecoveryUsed(false)
      setUser(current => current ? { ...current, mfa_verified: true, mfa_recovery_used: false } : current)
      setMfaEnrollmentRequired(false)
      setNotice('MFA attivata. Salva ora i codici di recupero: non saranno mostrati di nuovo.')
      await loadWorkspace()
    } catch (e) { setError(e instanceof Error ? e.message : 'Verifica TOTP non riuscita.') }
    finally { setBusy(false) }
  }
  async function changePassword(event: FormEvent) {
    event.preventDefault()
    setError('')
    setNotice('')
    if (newPassword !== confirmNewPassword) {
      setError('La conferma della nuova password non coincide.')
      return
    }
    setBusy(true)
    try {
      const result = await api<{ status: string; revoked_sessions: number; reauthentication_required: boolean }>('/api/v1/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword })
      })
      setToken('')
      setUser(null)
      setPassword('')
      setCurrentPassword('')
      setNewPassword('')
      setConfirmNewPassword('')
      setNotice('Password aggiornata. ' + result.revoked_sessions + ' sessioni revocate: accedi nuovamente con la nuova password.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Modifica password non riuscita.')
    } finally { setBusy(false) }
  }
  async function createInvestigation(event: FormEvent) {
    event.preventDefault()
    if (!newOrganization) {
      setError('Seleziona un’organizzazione per creare l’indagine.')
      return
    }
    setBusy(true)
    try {
      const created = await api<Investigation>('/api/v1/investigations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          organization_id: newOrganization,
          title: newTitle,
          description: newDescription,
          autonomy_mode: autonomy
        })
      })
      setInvestigations(items => [created, ...items])
      setSelectedInvestigationId(created.id)
      setNewTitle('')
      setNewDescription('')
      setModal(false)
      setNotice('Indagine creata e registrata.')
      setView('Investigations')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione indagine non riuscita.')
    } finally { setBusy(false) }
  }

  async function uploadEvidence(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !selectedFile) return
    setBusy(true)
    const form = new FormData()
    form.append('file', selectedFile)
    form.append('notes', evidenceNotes)
    try {
      await api('/api/v1/investigations/' + selectedInvestigationId + '/evidence', {
        method: 'POST', body: form
      })
      setSelectedFile(null)
      setEvidenceNotes('')
      await loadInvestigationData(selectedInvestigationId)
      setNotice('Reperto acquisito. SHA-256 e evento di custodia registrati.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Caricamento non riuscito.')
    } finally { setBusy(false) }
  }

  async function verifyEvidence(id: string) {
    setBusy(true)
    try {
      const result = await api<{ matches: boolean; status: string; note: string }>(
        `/api/v1/evidence/${id}/verify`, { method: 'POST' }
      )
      await loadInvestigationData(selectedInvestigationId)
      setNotice(result.matches
        ? 'Hash corrispondente. Integrità dei byte confermata; non equivale ad autenticità della fonte.'
        : 'ATTENZIONE: hash differente. Il reperto è stato marcato come non attendibile.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verifica non riuscita.')
    } finally { setBusy(false) }
  }

  async function inspectEvidenceProvenance(id: string) {
    if (provenanceEvidenceId === id) {
      setProvenanceEvidenceId('')
      setEvidenceProvenance(null)
      setDerivativeSourceFileId('')
      setDerivativeFile(null)
      return
    }
    try {
      setDerivativeSourceFileId('')
      setDerivativeFile(null)
      const result = await api<Record<string, unknown>>(`/api/v1/evidence/${id}/provenance`)
      setEvidenceProvenance(result)
      setProvenanceEvidenceId(id)
      await loadEvidenceAnnotations(id)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile leggere la provenienza del reperto.')
    }
  }

  async function loadEvidenceAnnotations(id: string) {
    const rows = await api<Array<{id:string;annotation_type:string;content:string;actor_reference:string;created_at:string}>>(
      `/api/v1/evidence/${id}/annotations`
    )
    setEvidenceAnnotations(rows)
  }

  async function createEvidenceAnnotation(event: FormEvent) {
    event.preventDefault()
    if (!provenanceEvidenceId || !annotationContent.trim()) return
    try {
      await api(`/api/v1/evidence/${provenanceEvidenceId}/annotations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ annotation_type: annotationType, content: annotationContent })
      })
      setAnnotationContent('')
      await loadEvidenceAnnotations(provenanceEvidenceId)
      const refreshedProvenance = await api<Record<string, unknown>>(
        `/api/v1/evidence/${provenanceEvidenceId}/provenance`
      )
      setEvidenceProvenance(refreshedProvenance)
      setNotice('Annotazione aggiunta alla cronologia forense. Le annotazioni precedenti non vengono sovrascritte.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile aggiungere l’annotazione.')
    }
  }

  async function registerEvidenceDerivative(event: FormEvent) {
    event.preventDefault()
    if (!provenanceEvidenceId || !derivativeSourceFileId || !derivativeFile) return
    if (derivativeFile.size > 25 * 1024 * 1024) {
      setError('Il file derivato supera il limite di 25 MB.')
      return
    }
    let configurationHash = ''
    try {
      const parsedConfiguration = JSON.parse(derivativeConfigurationJson)
      if (!parsedConfiguration || typeof parsedConfiguration !== 'object' || Array.isArray(parsedConfiguration)) {
        throw new Error('La configurazione deve essere un oggetto JSON.')
      }
      const canonicalize = (value: unknown): unknown => {
        if (Array.isArray(value)) return value.map(canonicalize)
        if (value && typeof value === 'object') {
          return Object.fromEntries(Object.keys(value as Record<string, unknown>).sort().map(key => [key, canonicalize((value as Record<string, unknown>)[key])]))
        }
        return value
      }
      const canonicalJson = JSON.stringify(canonicalize(parsedConfiguration))
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalJson))
      configurationHash = Array.from(new Uint8Array(digest)).map(byte => byte.toString(16).padStart(2, '0')).join('')
      setDerivativeConfigurationHash(configurationHash)
    } catch (e) {
      setError(e instanceof Error ? 'Configurazione JSON non valida: ' + e.message : 'Configurazione JSON non valida.')
      return
    }
    setDerivativeSubmitting(true)
    try {
      const body = new FormData()
      body.append('file', derivativeFile)
      body.append('tool_name', derivativeToolName.trim())
      body.append('tool_version', derivativeToolVersion.trim())
      body.append('configuration_sha256', configurationHash)
      body.append('notes', derivativeNotes)
      const response = await fetch(API + '/api/v1/evidence/' + provenanceEvidenceId + '/files/' + derivativeSourceFileId + '/derivatives', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + token,
          'X-MOSAIC-Installation-ID': installationId.trim()
        },
        body
      })
      const payload = await response.json().catch(() => ({}))
      if (!response.ok) {
        const detail = payload && typeof payload.detail === 'string' ? payload.detail : 'Registrazione del derivato non riuscita.'
        throw new Error(detail)
      }
      const refreshed = await api<Record<string, unknown>>('/api/v1/evidence/' + provenanceEvidenceId + '/provenance')
      setEvidenceProvenance(refreshed)
      setDerivativeFile(null)
      setDerivativeNotes('')
      setDerivativeConfigurationJson('{}')
      setNotice('File derivato registrato. Hash e dimensione sono stati calcolati dal server; l’esecuzione dello strumento resta dichiarata dall’operatore.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile registrare il file derivato.')
    } finally {
      setDerivativeSubmitting(false)
    }
  }

  async function executeBuiltinTextNormalization() {
    if (!provenanceEvidenceId || !derivativeSourceFileId) {
      setError('Seleziona prima un file sorgente.')
      return
    }
    setDerivativeSubmitting(true)
    try {
      const response = await fetch(
        API + '/api/v1/evidence/' + provenanceEvidenceId + '/files/' + derivativeSourceFileId + '/transform',
        {
          method: 'POST',
          headers: {
            Authorization: 'Bearer ' + token,
            'X-MOSAIC-Installation-ID': installationId.trim(),
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            tool_name: 'mosaic.text_utf8_normalize',
            configuration: { newline: 'lf', strip_utf8_bom: true },
            notes: derivativeNotes
          })
        }
      )
      const payload = await response.json().catch(() => ({}))
      if (!response.ok) {
        const detail = payload && typeof payload.detail === 'string'
          ? payload.detail
          : 'Trasformazione UTF-8 non riuscita.'
        throw new Error(detail)
      }
      const refreshed = await api<Record<string, unknown>>(
        '/api/v1/evidence/' + provenanceEvidenceId + '/provenance'
      )
      setEvidenceProvenance(refreshed)
      setDerivativeNotes('')
      setNotice('Normalizzazione UTF-8 eseguita nel runner Docker. Derivato, digest e attestazione di esecuzione sono stati registrati.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile eseguire la normalizzazione UTF-8.')
    } finally {
      setDerivativeSubmitting(false)
    }
  }

  async function loadStorageRecoveryCandidates() {
    setRecoveryBusy(true)
    try {
      const result = await api<{candidates:StorageRecoveryCandidate[]}>(
        '/api/v1/evidence/storage-write-intents/recovery-candidates'
      )
      setStorageRecoveryCandidates(result.candidates || [])
      setSelectedRecoveryIntentId(current =>
        (result.candidates || []).some(item => item.intent_id === current)
          ? current
          : (result.candidates?.[0]?.intent_id || '')
      )
      setRecoveryStorageVersionId('')
      setNotice(`Candidati di recupero caricati: ${result.candidates?.length || 0}. Lo storage non è stato modificato.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile caricare i candidati di recupero.')
    } finally {
      setRecoveryBusy(false)
    }
  }

  async function recoverStorageWriteIntent(event: FormEvent) {
    event.preventDefault()
    const candidate = storageRecoveryCandidates.find(item => item.intent_id === selectedRecoveryIntentId)
    if (!candidate) {
      setError('Seleziona un intento di recupero.')
      return
    }
    if (candidate.storage_backend === 's3' && !recoveryStorageVersionId.trim()) {
      setError('Per S3 devi indicare il VersionId esatto dell’oggetto.')
      return
    }
    if (recoveryNotes.trim().length < 10) {
      setError('Inserisci una motivazione di almeno 10 caratteri.')
      return
    }
    const accepted = window.confirm(
      'Confermi l’adozione del file orfano? MOSAIC verificherà SHA-256 e dimensione e registrerà il recupero nella catena di custodia.'
    )
    if (!accepted) return

    setRecoveryBusy(true)
    try {
      await api('/api/v1/evidence/storage-write-intents/' + candidate.intent_id + '/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          confirmation: 'ADOPT_VERIFIED_ORPHAN',
          storage_version_id: candidate.storage_backend === 's3' ? recoveryStorageVersionId.trim() : null,
          notes: recoveryNotes.trim()
        })
      })
      setRecoveryNotes('')
      setRecoveryStorageVersionId('')
      await loadStorageRecoveryCandidates()
      if (provenanceEvidenceId) {
        const refreshed = await api<Record<string, unknown>>('/api/v1/evidence/' + provenanceEvidenceId + '/provenance')
        setEvidenceProvenance(refreshed)
      }
      if (selectedInvestigationId) await loadInvestigationData(selectedInvestigationId)
      setNotice('File orfano recuperato dopo verifica SHA-256 e dimensione. Catena di custodia aggiornata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Recupero del file orfano non riuscito.')
    } finally {
      setRecoveryBusy(false)
    }
  }

  async function downloadVerifiedEvidenceFile(
    evidenceId: string,
    file: { id: string; original_filename: string; content_hash: string }
  ) {
    const response = await fetch(API + `/api/v1/evidence/${evidenceId}/files/${file.id}/download`, {
      headers: {
        Authorization: `Bearer ${token}`,
        'X-MOSAIC-Installation-ID': installationId.trim()
      }
    })
    if (!response.ok) throw new Error('Download non autorizzato o file non disponibile.')
    const expectedHash = response.headers.get('X-Content-SHA256')?.trim().toLowerCase()
    if (!expectedHash || !/^[a-f0-9]{64}$/.test(expectedHash)) {
      throw new Error('Download bloccato: hash SHA-256 atteso assente o non valido.')
    }
    const blob = await response.blob()
    const bytes = await blob.arrayBuffer()
    const digest = await crypto.subtle.digest('SHA-256', bytes)
    const actualHash = Array.from(new Uint8Array(digest), value => value.toString(16).padStart(2, '0')).join('')
    if (actualHash !== expectedHash || actualHash !== file.content_hash.toLowerCase()) {
      throw new Error('Download bloccato: SHA-256 dei byte ricevuti diverso dall’impronta della versione selezionata.')
    }
    const verifiedBlob = new Blob([bytes], { type: blob.type || 'application/octet-stream' })
    const url = URL.createObjectURL(verifiedBlob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = file.original_filename || 'evidence.bin'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    setNotice(`Download verificato: ${file.original_filename} · SHA-256 corrispondente.`)
  }

  async function downloadEvidence(item: EvidenceItem) {
    try {
      const provenance = await api<Record<string, unknown>>(`/api/v1/evidence/${item.id}/provenance`)
      const files = provenance.files as Array<{id:string;file_role:string;original_filename:string;content_hash:string}> | undefined
      const original = files?.find(file => file.file_role === 'original')
      if (!original) throw new Error('File originale non presente nella provenienza del reperto.')
      await downloadVerifiedEvidenceFile(item.id, original)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Download non riuscito.')
    }
  }

  async function createEntity(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId) return
    try {
      const created = await api<EntityItem>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ entity_type: entityType, display_label: entityLabel })
        }
      )
      setEntities(items => [...items, created])
      setSelectedGraphEntityId(created.id)
      setEntityLabel('')
      setNotice('Entità creata nello stato “under review”.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione entità non riuscita.')
    }
  }

  async function createRelationship(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId) return
    if (!relationshipSource || !relationshipTarget || relationshipSource === relationshipTarget) {
      setError('Seleziona due entità distinte per creare una relazione.')
      return
    }
    const confidence = Number(relationshipConfidence)
    if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1 || !relationshipProvenance.trim()) {
      setError('Inserisci una confidenza tra 0 e 1 e un riferimento di provenienza.')
      return
    }
    try {
      const created = await api<RelationshipItem>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/relationships`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            source_entity_id: relationshipSource,
            target_entity_id: relationshipTarget,
            relationship_type: relationshipType,
            confidence,
            provenance_reference: relationshipProvenance.trim()
          })
        }
      )
      setRelationships(items => [...items, created])
      setRelationshipProvenance('')
      setNotice('Relazione salvata come suggerita, non come fatto verificato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione relazione non riuscita.')
    }
  }

  async function reviewRelationship(id: string, verificationStatus: 'verified' | 'disputed' | 'rejected') {
    if (!selectedInvestigationId) return
    try {
      const updated = await api<RelationshipItem>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/relationships/${id}/review`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
          verification_status: verificationStatus,
          review_note: relationshipReviewNote.trim() || null
        }) }
      )
      setRelationships(items => items.map(item => item.id === id ? updated : item))
      setRelationshipReviewNote('')
      setNotice(verificationStatus === 'verified' ? 'Relazione verificata e registrata.' : verificationStatus === 'disputed' ? 'Relazione contestata e registrata.' : 'Relazione respinta e registrata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revisione relazione non riuscita.')
    }
  }

  async function addEntityIdentifier(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !selectedGraphEntityId) return
    if (!newIdentifierType.trim() || !newIdentifierValue.trim() || !newIdentifierProvenance.trim()) {
      setError('Compila tipo, valore e provenienza dell’identificativo.')
      return
    }
    try {
      await api(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/identifiers`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
          identifier_type: newIdentifierType.trim(),
          value: newIdentifierValue.trim(),
          provenance_reference: newIdentifierProvenance.trim()
        }) }
      )
      setNewIdentifierValue('')
      setNewIdentifierProvenance('')
      await loadEntityDetail(selectedGraphEntityId)
      setNotice('Identificativo aggiunto e collegato alla sua provenienza.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiunta identificativo non riuscita.')
    }
  }

  async function addEntityAttribute(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !selectedGraphEntityId) return
    if (!newAttributeKey.trim() || !newAttributeValue.trim() || !newAttributeProvenance.trim()) {
      setError('Compila chiave, valore e provenienza dell’attributo.')
      return
    }
    try {
      await api(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/attributes`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
          attribute_key: newAttributeKey.trim(),
          value: { text: newAttributeValue.trim() },
          provenance_reference: newAttributeProvenance.trim()
        }) }
      )
      setNewAttributeKey('')
      setNewAttributeValue('')
      setNewAttributeProvenance('')
      await loadEntityDetail(selectedGraphEntityId)
      setNotice('Attributo aggiunto con riferimento di provenienza.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiunta attributo non riuscita.')
    }
  }

  async function addEntityObservation(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !selectedGraphEntityId) return
    if (!observationEvidenceId || !observationValue.trim() || !observationSource.trim()) {
      setError('Seleziona un reperto e compila descrizione e riferimento della fonte.')
      return
    }
    const confidence = Number(observationConfidence)
    if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
      setError('La confidenza deve essere compresa tra 0 e 1.')
      return
    }
    try {
      await api(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/observations`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
          evidence_id: observationEvidenceId,
          observation_kind: observationKind,
          source_reference: observationSource.trim(),
          confidence,
          value: { text: observationValue.trim() },
          ...(observationDate ? { observed_at: new Date(observationDate).toISOString() } : {})
        }) }
      )
      setObservationValue('')
      setObservationSource('')
      setObservationDate('')
      await loadEntityDetail(selectedGraphEntityId)
      setNotice('Osservazione collegata al reperto. La provenienza è stata registrata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Registrazione osservazione non riuscita.')
    }
  }

  async function searchGraphIdentifiers(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !identifierSearchValue.trim()) return
    try {
      const params = new URLSearchParams({ value: identifierSearchValue.trim(), limit: '100' })
      if (identifierSearchType.trim()) params.set('identifier_type', identifierSearchType.trim())
      const result = await api<{count:number;matches:Array<{identifier_id:string;identifier_type:string;value:string;provenance_reference:string;entity:EntityItem}>}>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/identifiers/search?${params.toString()}`
      )
      setIdentifierSearchResults(result.matches || [])
      setIdentifierSearchCount(result.count)
      setNotice(`Ricerca completata: ${result.count} corrispondenze.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Ricerca identificativi non riuscita.')
    }
  }

  async function suggestGraphCorrelations() {
    if (!selectedInvestigationId || !selectedGraphEntityId) return
    setGraphAnalysisBusy(true)
    try {
      const result = await api<{ correlations: GraphCorrelationItem[] }>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/correlations/suggest?limit=20`,
        { method: 'POST' }
      )
      setGraphCorrelations(result.correlations || [])
      setNotice(`Analisi completata: ${result.correlations?.length || 0} correlazioni candidate.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Analisi degli identificativi non riuscita.')
    } finally { setGraphAnalysisBusy(false) }
  }

  async function reviewGraphCorrelation(id: string, review_status: 'accepted' | 'rejected') {
    try {
      const updated = await api<GraphCorrelationItem>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/correlations/${id}/review`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ review_status }) }
      )
      setGraphCorrelations(items => items.map(item => item.id === id ? updated : item))
      setNotice(review_status === 'accepted' ? 'Correlazione accettata.' : 'Correlazione rifiutata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revisione della correlazione non riuscita.')
    }
  }

  async function loadTemporalCorrelations() {
    if (!selectedInvestigationId || !selectedGraphEntityId) return
    const hours = Number(temporalWindowHours)
    if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
      setError('La finestra temporale deve essere compresa tra 1 e 720 ore.')
      return
    }
    setGraphAnalysisBusy(true)
    try {
      const result = await api<{ correlations: TemporalCorrelationItem[] }>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/temporal-correlations?window_hours=${hours}&limit=20`
      )
      setTemporalCorrelations(result.correlations || [])
      setNotice(`Analisi temporale completata: ${result.correlations?.length || 0} candidati.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Analisi temporale non riuscita.')
    } finally { setGraphAnalysisBusy(false) }
  }

  async function mergeSelectedEntity() {
    if (!selectedInvestigationId || !selectedGraphEntityId || !mergeTargetEntityId) return
    if (mergeTargetEntityId === selectedGraphEntityId) {
      setError('Scegli un’entità canonica diversa da quella selezionata.')
      return
    }
    if (mergeReason.trim().length < 8) {
      setError('La motivazione deve contenere almeno 8 caratteri.')
      return
    }
    setGraphAnalysisBusy(true)
    try {
      await api(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/merge`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ canonical_entity_id: mergeTargetEntityId, reason: mergeReason.trim() }) }
      )
      setEntities(items => items.map(item => item.id === selectedGraphEntityId
        ? { ...item, resolution_status: 'merged' } : item))
      setMergeReason('')
      setMergeTargetEntityId('')
      setNotice('Alias registrato. Le evidenze e la provenienza restano associate all’entità originale.')
      await loadResolutionHistory(selectedGraphEntityId)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unione delle entità non riuscita.')
    } finally { setGraphAnalysisBusy(false) }
  }

  async function loadResolutionHistory(entityId: string) {
    if (!selectedInvestigationId || !entityId) return
    try {
      const result = await api<{ events: Array<{id:string;operation:string;actor_reference:string;occurred_at:string;details:Record<string, unknown>;event_hash:string}> }>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${entityId}/resolution-history?limit=100`
      )
      setResolutionHistory(result.events || [])
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Cronologia risoluzione non disponibile.')
    }
  }

  async function loadInvestigationAuditEvents(offset = 0) {
    if (!selectedInvestigationId) return
    try {
      const result = await api<{total:number;events:Array<{id:string;actor_type:string;actor_reference:string;action:string;result:string;occurred_at:string;details:Record<string,unknown>;event_hash:string}>}>(
        `/api/v1/investigations/${selectedInvestigationId}/audit/events?limit=100&offset=${offset}`
      )
      setAuditEvents(result.events || [])
      setAuditEventTotal(result.total || 0)
      setAuditEventOffset(offset)
      setNotice(`Cronologia caricata: ${result.events.length} eventi su ${result.total}.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Cronologia attività non disponibile. Verifica di avere il permesso audit.read.')
    }
  }

  async function verifyInvestigationAuditIntegrity() {
    if (!selectedInvestigationId) return
    setAuditIntegrityBusy(true)
    try {
      const result = await api<Record<string, unknown>>(
        `/api/v1/investigations/${selectedInvestigationId}/audit/integrity`
      )
      setAuditIntegrity(result)
      setNotice('Verifica della catena hash della cronologia completata. Esamina il risultato restituito dal server.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verifica integrità cronologia non riuscita.')
    } finally {
      setAuditIntegrityBusy(false)
    }
  }

  async function loadEntityDetail(entityId: string) {
    if (!selectedInvestigationId || !entityId) return
    try {
      const detail = await api<{
        identifiers:Array<{id:string;identifier_type:string;value:string;provenance_reference:string}>
        attributes:Array<{id:string;attribute_key:string;value:unknown;provenance_reference:string}>
        observations:Array<{id:string;evidence_id:string;observation_kind:string;observed_at:string;confidence:number;value:unknown;source_reference:string}>
      }>(`/api/v1/investigations/${selectedInvestigationId}/graph/entities/${entityId}`)
      setEntityDetail(detail)
      setSplitIdentifierIds([])
      setSplitAttributeIds([])
      setSplitObservationIds([])
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Dettaglio entità non disponibile.')
    }
  }

  async function splitSelectedEntity() {
    if (!selectedInvestigationId || !selectedGraphEntityId || !entityDetail) return
    if (!splitIdentifierIds.length && !splitAttributeIds.length && !splitObservationIds.length) {
      setError('Seleziona almeno un identificativo, attributo o osservazione.')
      return
    }
    if (!splitLabel.trim() || splitReason.trim().length < 8) {
      setError('Inserisci un’etichetta e una motivazione di almeno 8 caratteri.')
      return
    }
    setGraphAnalysisBusy(true)
    try {
      const result = await api<{new_entity: EntityItem}>(
        `/api/v1/investigations/${selectedInvestigationId}/graph/entities/${selectedGraphEntityId}/split`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ display_label: splitLabel.trim(), identifier_ids: splitIdentifierIds,
            attribute_ids: splitAttributeIds, observation_ids: splitObservationIds, reason: splitReason.trim() }) }
      )
      setEntities(items => [...items, result.new_entity])
      setSelectedGraphEntityId(result.new_entity.id)
      setSplitLabel('')
      setSplitReason('')
      setEntityDetail(null)
      setSplitIdentifierIds([])
      setSplitAttributeIds([])
      setSplitObservationIds([])
      setNotice('Entità separata. I record selezionati sono stati riassegnati mantenendo la provenienza.')
      await loadInvestigationData(selectedInvestigationId)
      setSelectedGraphEntityId(result.new_entity.id)
      await loadResolutionHistory(result.new_entity.id)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Separazione dell’entità non riuscita.')
    } finally { setGraphAnalysisBusy(false) }
  }

  async function createDemoJob(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !selectedModuleKey) {
      setError('Seleziona un’indagine e un modulo.')
      return
    }
    setBusy(true)
    try {
      const module = modules.find(item => item.module_key === selectedModuleKey)
      if (!module) throw new Error('Modulo non disponibile.')
      const created = await api<JobItem>(`/api/v1/investigations/${selectedInvestigationId}/jobs`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Idempotency-Key': crypto.randomUUID()
        },
        body: JSON.stringify({
          module_key: module.module_key,
          module_version: module.version,
          input_parameters: { text: moduleText }
        })
      })
      setJobs(items => [created, ...items.filter(item => item.id !== created.id)])
      setNotice('Job messo in coda. Verrà prelevato da un worker compatibile.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione job non riuscita.')
    } finally { setBusy(false) }
  }

  async function refreshJobs() {
    if (!selectedInvestigationId) return
    try {
      const items = await api<JobItem[]>(`/api/v1/investigations/${selectedInvestigationId}/jobs`)
      setJobs(items)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile aggiornare i job.')
    }
  }

  async function inspectJob(id: string) {
    try {
      const item = await api<JobItem>(`/api/v1/jobs/${id}`)
      setJobs(current => current.map(existing => existing.id === id ? item : existing))
      if (item.latest_attempt?.output) {
        setNotice('Risultato job: ' + JSON.stringify(item.latest_attempt.output))
      } else {
        setNotice('Stato job: ' + item.status + (item.latest_attempt?.error_code ? ' · ' + item.latest_attempt.error_code : ''))
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Dettaglio job non disponibile.')
    }
  }

  async function promoteIndicator(job: JobItem) {
    if (!selectedInvestigationId || job.status !== 'succeeded') return
    const output = job.latest_attempt?.output
    if (!output || typeof output.normalized_value !== 'string' || typeof output.indicator_type !== 'string') {
      setError('Il risultato non contiene un indicatore normalizzato valido.')
      return
    }
    setBusy(true)
    try {
      const promoted = await api<{ entity_id: string; identifier_id: string; indicator_type: string; normalized_value: string; resolution_status: string; observation_id?: string | null }>(
        `/api/v1/jobs/${job.id}/promote-indicator`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...(promotionEvidenceId ? { evidence_id: promotionEvidenceId, observation_confidence: 0.5 } : {})
          })
        }
      )
      await loadInvestigationData(selectedInvestigationId)
      setSelectedGraphEntityId(promoted.entity_id)
      await loadEntityDetail(promoted.entity_id)
      setNotice(
        `Indicatore ${promoted.indicator_type} aggiunto al Knowledge Graph: ${promoted.normalized_value}. ` +
        (promoted.observation_id ? 'Osservazione collegata al reperto selezionato. ' : '') +
        `Stato: ${promoted.resolution_status}.`
      )
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Promozione dell’indicatore non riuscita.')
    } finally { setBusy(false) }
  }

  async function cancelJob(id: string) {
    try {
      const item = await api<JobItem>(`/api/v1/jobs/${id}/cancel`, { method: 'POST' })
      setJobs(current => current.map(existing => existing.id === id ? item : existing))
      setNotice('Job annullato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Annullamento job non riuscito.')
    }
  }

  async function loadWorkers() {
    try {
      const items = await api<WorkerItem[]>('/api/v1/workers')
      setWorkers(items)
    } catch {
      // La lista worker è disponibile solo a Owner/Admin con MFA.
      setWorkers([])
    }
  }

  async function registerWorker(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    try {
      const result = await api<{ worker: { id: string }; credential: { token: string } }>('/api/v1/workers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          worker_name: workerName,
          worker_version: '1.0',
          region: 'local',
          capabilities: { capabilities: ['python3'], max_classification: 'internal' },
          capacity_cpu: 1,
          capacity_memory_mb: 512,
          credential_ttl_days: 90
        })
      })
      setWorkerId(result.worker.id)
      setWorkerToken(result.credential.token)
      setNotice('Worker registrato. Copia subito il token: non verrà mostrato di nuovo.')
      await loadWorkers()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Registrazione worker non riuscita.')
    } finally { setBusy(false) }
  }

  async function copyWorkerToken() {
    try {
      await navigator.clipboard.writeText(workerToken)
      setNotice('Token worker copiato negli appunti.')
    } catch {
      setError('Copia automatica non disponibile: seleziona e copia il token visualizzato.')
    }
  }

  const loadCollaboration = useCallback(async (id: string) => {
    if (!id || !token) {
      setParticipants([])
      setInvitations([])
      return
    }
    try {
      const participantItems = await api<ParticipantItem[]>(`/api/v1/investigations/${id}/participants`)
      setParticipants(participantItems)
      try {
        const invitationItems = await api<InvitationItem[]>(`/api/v1/investigations/${id}/invitations`)
        setInvitations(invitationItems)
      } catch {
        // La consultazione degli inviti è riservata a Owner/Admin.
        setInvitations([])
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile caricare i partecipanti.')
    }
  }, [api, token])

  const loadClassification = useCallback(async (id: string) => {
    if (!id || !token) {
      setClassification(null)
      setDeclassificationRequests([])
      return
    }
    try {
      const snapshot = await api<ClassificationSnapshot>(`/api/v1/investigations/${id}/classification`)
      setClassification(snapshot)
      setClassificationEvidenceId(current => snapshot.evidence.some(item => item.id === current) ? current : (snapshot.evidence[0]?.id || ''))
      try {
        const requests = await api<ClassificationRequestItem[]>(`/api/v1/investigations/${id}/classification/declassification-requests`)
        setDeclassificationRequests(requests)
      } catch {
        setDeclassificationRequests([])
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile caricare la classificazione.')
    }
  }, [api, token])

  const loadOrganizationMembers = useCallback(async (id: string) => {
    if (!id || !token) {
      setOrganizationMembers([])
      return
    }
    try {
      const members = await api<OrganizationMember[]>(`/api/v1/organizations/${id}/memberships`)
      setOrganizationMembers(members)
      setTargetMemberUserId(current => members.some(item => item.user_id === current) ? current : (members.find(item => item.user_id !== user?.id)?.user_id || ''))
    } catch (e) {
      setOrganizationMembers([])
      setError(e instanceof Error ? e.message : 'Directory membership non disponibile.')
    }
  }, [api, token, user])

  const loadOrganizationQuota = useCallback(async (id: string) => {
    if (!id || !token) {
      setOrganizationQuota(null)
      return
    }
    try {
      const result = await api<OrganizationQuota>(`/api/v1/organizations/${id}/quotas`)
      setOrganizationQuota(result)
    } catch (e) {
      setOrganizationQuota(null)
      setError(e instanceof Error ? e.message : 'Quote organizzative non disponibili.')
    }
  }, [api, token])

  async function saveOrganizationQuota(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId || !organizationQuota) return
    try {
      const updated = await api<OrganizationQuota>(`/api/v1/organizations/${selectedOrganizationId}/quotas`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          max_queued_jobs: organizationQuota.max_queued_jobs,
          max_concurrent_jobs: organizationQuota.max_concurrent_jobs,
          max_jobs_per_day: organizationQuota.max_jobs_per_day,
          reason: quotaReason
        })
      })
      setOrganizationQuota(updated)
      setQuotaReason('')
      setNotice('Quote operative aggiornate e registrate nel security audit.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiornamento quote non riuscito.')
    }
  }

  const loadOrganizationInvitations = useCallback(async (id: string) => {
    if (!id || !token) {
      setOrganizationInvitations([])
      return
    }
    try {
      const items = await api<OrganizationInvitationItem[]>(`/api/v1/organizations/${id}/invitations`)
      setOrganizationInvitations(items)
    } catch (e) {
      setOrganizationInvitations([])
      setError(e instanceof Error ? e.message : 'Inviti organizzativi non disponibili.')
    }
  }, [api, token])

  async function createOrganizationInvitation(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId) return
    try {
      const result = await api<{ delivery_status: string }>(`/api/v1/organizations/${selectedOrganizationId}/invitations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: organizationInviteEmail,
          role_code: organizationInviteRole,
          expires_at: new Date(organizationInviteExpiry).toISOString()
        })
      })
      setOrganizationInviteEmail('')
      await loadOrganizationInvitations(selectedOrganizationId)
      setNotice(result.delivery_status === 'queued' ? 'Invito creato e inserito nella coda email. La consegna avverrà in background.' : 'Invito creato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione invito non riuscita.')
    }
  }

  async function revokeOrganizationInvitation(invitationId: string) {
    if (!selectedOrganizationId) return
    try {
      await api(`/api/v1/organizations/${selectedOrganizationId}/invitations/${invitationId}/revoke`, { method: 'POST' })
      await loadOrganizationInvitations(selectedOrganizationId)
      setNotice('Invito organizzativo revocato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revoca invito non riuscita.')
    }
  }

  async function acceptOrganizationInvitation(event: FormEvent) {
    event.preventDefault()
    try {
      const result = await api<{ organization_id: string; role_code: string }>(
        '/api/v1/organizations/invitations/accept',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: acceptOrganizationInviteToken })
        }
      )
      setAcceptOrganizationInviteToken('')
      await loadWorkspace()
      setSelectedOrganizationId(result.organization_id)
      setNotice(`Invito accettato. Ora sei membro con ruolo ${result.role_code}.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Accettazione invito non riuscita.')
    }
  }

  async function updateOrganizationMembership(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId || !targetMemberUserId) return
    try {
      await api(
        `/api/v1/organizations/${selectedOrganizationId}/memberships/${targetMemberUserId}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            role_code: membershipRole,
            status: membershipStatus,
            expires_at: membershipExpiry ? new Date(membershipExpiry).toISOString() : null,
            reason: membershipReason
          })
        }
      )
      setMembershipReason('')
      await loadOrganizationMembers(selectedOrganizationId)
      await loadWorkspace()
      setNotice('Membership aggiornata. La revoca o sospensione è applicata alle richieste successive.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiornamento membership non riuscito.')
    }
  }

  const loadTeams = useCallback(async (organizationId: string) => {
    if (!organizationId || !token) {
      setTeams([])
      setTeamMembers([])
      setSelectedTeamId('')
      return
    }
    try {
      const items = await api<TeamItem[]>(`/api/v1/organizations/${organizationId}/teams`)
      setTeams(items)
      setSelectedTeamId(current => items.some(item => item.id === current) ? current : (items[0]?.id || ''))
    } catch (e) {
      setTeams([])
      setTeamMembers([])
      setError(e instanceof Error ? e.message : 'Impossibile caricare i team.')
    }
  }, [api, token])

  const loadInvestigationTeamGrants = useCallback(async (investigationId: string) => {
    if (!investigationId || !token) {
      setInvestigationTeamGrants([])
      return
    }
    try {
      const items = await api<InvestigationTeamGrant[]>(`/api/v1/investigations/${investigationId}/teams`)
      setInvestigationTeamGrants(items)
    } catch (e) {
      setInvestigationTeamGrants([])
      setError(e instanceof Error ? e.message : 'Impossibile caricare i team condivisi con l’indagine.')
    }
  }, [api, token])

  const loadInvestigationOrganizationShares = useCallback(async (investigationId: string) => {
    if (!investigationId || !token) {
      setInvestigationOrganizationShares([])
      return
    }
    try {
      const items = await api<InvestigationOrganizationShare[]>(`/api/v1/investigations/${investigationId}/organizations`)
      setInvestigationOrganizationShares(items)
    } catch (e) {
      setInvestigationOrganizationShares([])
      setError(e instanceof Error ? e.message : 'Impossibile caricare le condivisioni organizzative.')
    }
  }, [api, token])

  async function grantInvestigationOrganization(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !shareOrganizationId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/organizations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          destination_organization_id: shareOrganizationId,
          role_code: shareOrganizationRole,
          expires_at: shareOrganizationExpiry ? new Date(shareOrganizationExpiry).toISOString() : null
        })
      })
      setShareOrganizationExpiry('')
      await loadInvestigationOrganizationShares(selectedInvestigationId)
      setNotice('Condivisione con l’organizzazione concessa e registrata nella cronologia.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Condivisione tra organizzazioni non riuscita.')
    }
  }

  async function revokeInvestigationOrganization(organizationId: string) {
    if (!selectedInvestigationId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/organizations/${organizationId}`, { method: 'DELETE' })
      await loadInvestigationOrganizationShares(selectedInvestigationId)
      setNotice('Condivisione organizzativa revocata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revoca condivisione organizzativa non riuscita.')
    }
  }

  async function grantTeamInvestigationAccess(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !grantTeamId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/teams`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          team_id: grantTeamId,
          role_code: grantTeamRole,
          expires_at: grantTeamExpiry ? new Date(grantTeamExpiry).toISOString() : null
        })
      })
      setGrantTeamExpiry('')
      await loadInvestigationTeamGrants(selectedInvestigationId)
      await loadWorkspace()
      setNotice('Accesso del team concesso all’indagine e registrato nella cronologia.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Condivisione con il team non riuscita.')
    }
  }

  async function revokeTeamInvestigationAccess(teamId: string) {
    if (!selectedInvestigationId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/teams/${teamId}`, { method: 'DELETE' })
      await loadInvestigationTeamGrants(selectedInvestigationId)
      setNotice('Accesso del team revocato. La modifica vale per le richieste successive.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revoca accesso team non riuscita.')
    }
  }

  const loadTeamMembers = useCallback(async (organizationId: string, teamId: string) => {
    if (!organizationId || !teamId || !token) {
      setTeamMembers([])
      return
    }
    try {
      const items = await api<TeamMemberItem[]>(`/api/v1/organizations/${organizationId}/teams/${teamId}/members`)
      setTeamMembers(items)
    } catch (e) {
      setTeamMembers([])
      setError(e instanceof Error ? e.message : 'Impossibile caricare i membri del team.')
    }
  }, [api, token])

  async function createTeam(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId) return
    try {
      await api<TeamItem>(`/api/v1/organizations/${selectedOrganizationId}/teams`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: teamName,
          description: teamDescription,
          parent_team_id: teamParentId || null
        })
      })
      setTeamName('')
      setTeamDescription('')
      setTeamParentId('')
      await loadTeams(selectedOrganizationId)
      setNotice('Team creato. La struttura organizzativa è stata aggiornata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione team non riuscita.')
    }
  }

  async function archiveTeam() {
    if (!selectedOrganizationId || !selectedTeamId) return
    try {
      await api(`/api/v1/organizations/${selectedOrganizationId}/teams/${selectedTeamId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'archived', reason: 'Archiviazione team da console amministrativa' })
      })
      setTeamMembers([])
      await loadTeams(selectedOrganizationId)
      setNotice('Team archiviato. Le membership attive sono state sospese.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Archiviazione team non riuscita.')
    }
  }

  async function addTeamMember(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId || !selectedTeamId || !teamMemberUserId) return
    try {
      await api(`/api/v1/organizations/${selectedOrganizationId}/teams/${selectedTeamId}/members`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_id: teamMemberUserId, role_code: teamMemberRole })
      })
      setTeamMemberUserId('')
      await loadTeamMembers(selectedOrganizationId, selectedTeamId)
      setNotice('Membro aggiunto al team.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiunta membro non riuscita.')
    }
  }

  async function revokeTeamMember(userId: string) {
    if (!selectedOrganizationId || !selectedTeamId) return
    try {
      await api(`/api/v1/organizations/${selectedOrganizationId}/teams/${selectedTeamId}/members/${userId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'revoked', reason: 'Revoca membership team da console amministrativa' })
      })
      await loadTeamMembers(selectedOrganizationId, selectedTeamId)
      setNotice('Appartenenza al team revocata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revoca non riuscita.')
    }
  }

  async function verifyAuditIntegrity() {
    setAuditBusy(true)
    setAuditReport(null)
    try {
      let endpoint = '/api/v1/audit/security/integrity'
      if (auditType === 'investigation') {
        if (!selectedInvestigationId) throw new Error('Seleziona un’indagine.')
        endpoint = `/api/v1/investigations/${selectedInvestigationId}/audit/integrity`
      } else if (auditType === 'custody') {
        if (!selectedInvestigationId || !auditEvidenceId) throw new Error('Seleziona un’indagine e un reperto.')
        endpoint = `/api/v1/investigations/${selectedInvestigationId}/evidence/${auditEvidenceId}/custody/integrity`
      }
      const result = await api<IntegrityReport>(endpoint)
      setAuditReport(result)
      setNotice(result.is_valid
        ? 'Catena verificata: gli hash e i collegamenti presenti nel database risultano coerenti.'
        : 'Anomalie rilevate nella catena. Consulta i dettagli e conserva il risultato della verifica.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verifica integrità non riuscita.')
    } finally {
      setAuditBusy(false)
    }
  }

  async function loadAuditCheckpoints() {
    try {
      const items = await api<AuditCheckpointItem[]>('/api/v1/audit/checkpoints')
      setAuditCheckpoints(items)
    } catch (e) {
      setAuditCheckpoints([])
      setError(e instanceof Error ? e.message : 'Elenco checkpoint non disponibile.')
    }
    try {
      const key = await api<AuditPublicKey>('/api/v1/audit/public-key')
      setAuditPublicKey(key)
    } catch {
      setAuditPublicKey(null)
    }
  }

  async function loadDeadLetters() {
    setDeadLettersBusy(true)
    try {
      const items = await api<DeadLetterItem[]>('/api/v1/operations/dead-letters?include_resolved=false&limit=100')
      setDeadLetters(items)
    } catch (e) {
      setDeadLetters([])
      setError(e instanceof Error ? e.message : 'Coda DLQ non disponibile. Sono richiesti Owner e MFA.')
    } finally { setDeadLettersBusy(false) }
  }

  async function replayDeadLetter(id: string) {
    if (deadLetterResolutionReference.trim().length < 3) { setError('Inserisci un riferimento operativo di almeno 3 caratteri prima del replay.'); return }
    setDeadLettersBusy(true)
    try {
      await api('/api/v1/operations/dead-letters/' + id + '/replay', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ resolution_reference: deadLetterResolutionReference.trim() }) })
      setNotice('Evento riaccodato. Il dispatcher tenterà nuovamente la consegna.')
      await loadDeadLetters()
    } catch (e) { setError(e instanceof Error ? e.message : 'Replay DLQ non riuscito.') }
    finally { setDeadLettersBusy(false) }
  }

  async function resolveDeadLetter(id: string) {
    if (deadLetterResolutionReference.trim().length < 3) { setError('Inserisci un riferimento operativo di almeno 3 caratteri.'); return }
    setDeadLettersBusy(true)
    try {
      await api('/api/v1/operations/dead-letters/' + id + '/resolve', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ resolution_reference: deadLetterResolutionReference.trim() }) })
      setNotice('Evento DLQ marcato come gestito senza riaccodare l’email.')
      await loadDeadLetters()
    } catch (e) { setError(e instanceof Error ? e.message : 'Risoluzione DLQ non riuscita.') }
    finally { setDeadLettersBusy(false) }
  }

  async function createAuditCheckpoint() {
    setAuditCheckpointBusy(true)
    setAuditCheckpointVerification(null)
    try {
      const item = await api<AuditCheckpointItem>('/api/v1/audit/checkpoints', { method: 'POST' })
      setAuditCheckpoints(current => [item, ...current.filter(existing => existing.id !== item.id)])
      if (item.public_key_base64url) {
        setAuditPublicKey({
          algorithm: 'Ed25519',
          public_key_base64url: item.public_key_base64url,
          key_id: 'default',
          purpose: 'Verifica offline delle firme checkpoint MOSAIC'
        })
      }
      setNotice('Checkpoint Merkle firmato Ed25519 creato. Stato ancoraggio esterno: non ancorato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione checkpoint non riuscita.')
    } finally {
      setAuditCheckpointBusy(false)
    }
  }

  async function verifyStoredCheckpoint(id: string) {
    setAuditCheckpointBusy(true)
    try {
      const result = await api<CheckpointVerification>(`/api/v1/audit/checkpoints/${id}/verify`)
      setAuditCheckpointVerification(result)
      setNotice(result.is_valid
        ? 'Checkpoint valido: copertura, Merkle root, hash e firma Ed25519 verificati.'
        : 'Checkpoint non valido: uno o più controlli non sono superati.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verifica checkpoint non riuscita.')
    } finally {
      setAuditCheckpointBusy(false)
    }
  }

  useEffect(() => {
    if (view === 'Operations DLQ' && token) void loadDeadLetters()
  }, [view, token])

  useEffect(() => {
    if (view === 'Audit Integrity' && auditType === 'security' && token) {
      void loadAuditCheckpoints()
    }
  }, [view, auditType, token])

  useEffect(() => {
    if (view === 'Organization Security' && selectedOrganizationId && token) {
      void loadOrganizationMembers(selectedOrganizationId)
    }
  }, [view, selectedOrganizationId, token, loadOrganizationMembers])

  useEffect(() => {
    if (view === 'Organization Security' && selectedOrganizationId && token) {
      void loadOrganizationInvitations(selectedOrganizationId)
    }
  }, [view, selectedOrganizationId, token, loadOrganizationInvitations])

  useEffect(() => {
    if (view === 'Organization Security' && selectedOrganizationId && token) {
      void loadOrganizationQuota(selectedOrganizationId)
    }
  }, [view, selectedOrganizationId, token, loadOrganizationQuota])

  useEffect(() => {
    if (view === 'Teams & Units' && selectedOrganizationId && token) {
      void loadTeams(selectedOrganizationId)
    }
  }, [view, selectedOrganizationId, token, loadTeams])

  useEffect(() => {
    if (view === 'Teams & Units' && selectedOrganizationId && token) {
      void loadOrganizationMembers(selectedOrganizationId)
    }
  }, [view, selectedOrganizationId, token, loadOrganizationMembers])

  useEffect(() => {
    if (view === 'Teams & Units' && selectedOrganizationId && selectedTeamId && token) {
      void loadTeamMembers(selectedOrganizationId, selectedTeamId)
    }
  }, [view, selectedOrganizationId, selectedTeamId, token, loadTeamMembers])

  useEffect(() => {
    if (view === 'Teams & Units' && selectedInvestigationId && token) {
      void loadInvestigationTeamGrants(selectedInvestigationId)
    }
  }, [view, selectedInvestigationId, token, loadInvestigationTeamGrants])

  useEffect(() => {
    if (view === 'Teams & Units' && selectedInvestigationId && token) {
      void loadInvestigationOrganizationShares(selectedInvestigationId)
    }
  }, [view, selectedInvestigationId, token, loadInvestigationOrganizationShares])

  async function grantMembershipClearance(event: FormEvent) {
    event.preventDefault()
    if (!selectedOrganizationId || !targetMemberUserId) return
    try {
      await api(
        `/api/v1/organizations/${selectedOrganizationId}/memberships/${targetMemberUserId}/clearance`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            clearance_level: targetClearance,
            reason: clearanceReason
          })
        }
      )
      setClearanceReason('')
      await loadOrganizationMembers(selectedOrganizationId)
      await loadWorkspace()
      setNotice('Clearance aggiornata e registrata nel security audit. La variazione è applicata alle richieste successive.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiornamento clearance non riuscito.')
    }
  }

  useEffect(() => {
    if (view === 'Classification' && selectedInvestigationId && token) {
      void loadClassification(selectedInvestigationId)
    }
  }, [view, selectedInvestigationId, token, loadClassification])

  useEffect(() => {
    if (!classification) return
    if (declassificationResourceType === 'investigation') {
      setDeclassificationResourceId(classification.investigation.id)
    } else {
      setDeclassificationResourceId(current =>
        classification.evidence.some(item => item.id === current)
          ? current
          : (classification.evidence[0]?.id || '')
      )
    }
  }, [classification, declassificationResourceType])

  useEffect(() => {
    if (view === 'Collaboration' && selectedInvestigationId && token) {
      void loadCollaboration(selectedInvestigationId)
    }
  }, [view, selectedInvestigationId, token, loadCollaboration])

  async function createInvitation(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId) return
    try {
      const result = await api<{ token: string; expires_at: string }>(
        `/api/v1/investigations/${selectedInvestigationId}/invitations`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: invitationEmail,
            role_code: invitationRole,
            expires_at: new Date(invitationExpiry).toISOString()
          })
        }
      )
      setInvitationToken(result.token)
      setInvitationEmail('')
      await loadCollaboration(selectedInvestigationId)
      setNotice('Invito creato. Il token è mostrato una sola volta: consegnalo al destinatario tramite un canale sicuro.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione invito non riuscita.')
    }
  }

  async function copyInvitationToken() {
    try {
      await navigator.clipboard.writeText(invitationToken)
      setNotice('Token invito copiato negli appunti.')
    } catch {
      setError('Copia automatica non disponibile: seleziona e copia il token mostrato.')
    }
  }

  async function revokeInvitation(id: string) {
    if (!selectedInvestigationId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/invitations/${id}/revoke`, { method: 'POST' })
      await loadCollaboration(selectedInvestigationId)
      setNotice('Invito revocato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revoca invito non riuscita.')
    }
  }

  async function changeParticipantStatus(userId: string, status: 'suspended' | 'revoked' | 'active') {
    if (!selectedInvestigationId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/participants/${userId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status })
      })
      await loadCollaboration(selectedInvestigationId)
      setNotice('Stato del partecipante aggiornato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aggiornamento partecipante non riuscito.')
    }
  }

  async function raiseClassification(resourceType: 'investigation' | 'evidence', resourceId: string) {
    if (!selectedInvestigationId || !resourceId) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/classification/raise`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          resource_type: resourceType,
          resource_id: resourceId,
          new_level: classificationTarget,
          reason: 'Innalzamento richiesto dall’analista tramite console di classificazione.'
        })
      })
      await loadClassification(selectedInvestigationId)
      await loadWorkspace()
      setNotice('Classificazione innalzata. La protezione ereditata è stata aggiornata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Innalzamento classificazione non riuscito.')
    }
  }

  async function createDeclassificationRequest(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !declassificationResourceId) return
    try {
      const result = await api<{ request_id: string; status: string }>(
        `/api/v1/investigations/${selectedInvestigationId}/classification/declassification-requests`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            resource_type: declassificationResourceType,
            resource_id: declassificationResourceId,
            requested_level: declassificationTarget,
            reason: declassificationReason
          })
        }
      )
      setDeclassificationReason('')
      await loadClassification(selectedInvestigationId)
      setNotice(`Richiesta ${result.request_id.slice(0, 8)} registrata. La classificazione non è stata ridotta.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Richiesta di declassificazione non riuscita.')
    }
  }

  async function decideDeclassification(requestId: string, decision: 'approve' | 'reject') {
    if (!selectedInvestigationId) return
    try {
      await api(
        `/api/v1/investigations/${selectedInvestigationId}/classification/declassification-requests/${requestId}/${decision}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            approval_reference: approvalReference,
            decision_reason: decisionReason
          })
        }
      )
      setApprovalReference('')
      setDecisionReason('')
      await loadClassification(selectedInvestigationId)
      await loadWorkspace()
      setNotice(decision === 'approve'
        ? 'Declassificazione approvata da un soggetto distinto e applicata secondo la policy.'
        : 'Richiesta di declassificazione respinta.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Decisione sulla declassificazione non riuscita.')
    }
  }

  async function transferOwnership(userId: string) {
    if (!selectedInvestigationId) return
    const accepted = window.confirm('Trasferire definitivamente la proprietà dell’indagine al partecipante selezionato? Il tuo ruolo diventerà Admin.')
    if (!accepted) return
    try {
      await api(`/api/v1/investigations/${selectedInvestigationId}/transfer-ownership`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ new_owner_user_id: userId })
      })
      await loadWorkspace()
      await loadCollaboration(selectedInvestigationId)
      setNotice('Proprietà dell’indagine trasferita.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Trasferimento proprietà non riuscito.')
    }
  }

  async function runInvestigationSearch(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || searchText.trim().length < 2) {
      setError('Seleziona un’indagine e inserisci almeno due caratteri.')
      return
    }
    try {
      const result = await api<SearchResults>(
        `/api/v1/investigations/${selectedInvestigationId}/search?q=${encodeURIComponent(searchText.trim())}&limit=50`
      )
      setSearchResults(result)
      setNotice('Ricerca completata esclusivamente sull’indagine selezionata.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Ricerca non riuscita.')
    }
  }

  async function loadInvestigationProvenance() {
    if (!selectedInvestigationId) {
      setError('Seleziona un’indagine prima di caricare la provenienza.')
      return
    }
    setProvenanceBusy(true)
    setError('')
    try {
      const result = await api<InvestigationReport>(`/api/v1/investigations/${selectedInvestigationId}/report`)
      if (!result.provenance_index || !Array.isArray(result.provenance_index.nodes) || !Array.isArray(result.provenance_index.edges)) {
        throw new Error('Il report non contiene un indice di provenienza valido.')
      }
      setInvestigationReport(result)
      const evidenceNodes = result.provenance_index.nodes.filter(node => node.type === 'evidence')
      setProvenanceSelectedEvidenceId(current =>
        evidenceNodes.some(node => node.id === `evidence:${current}`) ? current : evidenceNodes[0]?.id.replace(/^evidence:/, '') || ''
      )
      setNotice('Indice di provenienza caricato dal report autorizzato.')
    } catch (e) {
      setInvestigationReport(null)
      setError(e instanceof Error ? e.message : 'Caricamento provenienza non riuscito.')
    } finally {
      setProvenanceBusy(false)
    }
  }

  const provenanceEvidenceNodes = investigationReport?.provenance_index.nodes.filter(node => node.type === 'evidence') || []
  const selectedProvenanceRoot = provenanceSelectedEvidenceId ? `evidence:${provenanceSelectedEvidenceId}` : ''
  const selectedProvenanceNodeIds = useMemo(() => {
    const index = investigationReport?.provenance_index
    if (!index || !selectedProvenanceRoot) return new Set<string>()
    const adjacency = new Map<string, string[]>()
    for (const edge of index.edges) {
      if (!adjacency.has(edge.source)) adjacency.set(edge.source, [])
      if (!adjacency.has(edge.target)) adjacency.set(edge.target, [])
      adjacency.get(edge.source)!.push(edge.target)
      adjacency.get(edge.target)!.push(edge.source)
    }
    const visited = new Set<string>([selectedProvenanceRoot])
    const queue = [selectedProvenanceRoot]
    for (let cursor = 0; cursor < queue.length; cursor += 1) {
      const current = queue[cursor]
      for (const next of adjacency.get(current) || []) {
        if (!visited.has(next)) { visited.add(next); queue.push(next) }
      }
    }
    return visited
  }, [investigationReport, selectedProvenanceRoot])
  const selectedProvenanceNodes = useMemo(
    () => (investigationReport?.provenance_index.nodes || []).filter(node => selectedProvenanceNodeIds.has(node.id)),
    [investigationReport, selectedProvenanceNodeIds]
  )
  const selectedProvenanceEdges = useMemo(
    () => (investigationReport?.provenance_index.edges || []).filter(edge => selectedProvenanceNodeIds.has(edge.source) && selectedProvenanceNodeIds.has(edge.target)),
    [investigationReport, selectedProvenanceNodeIds]
  )

  async function exportReportJson() {
    if (!selectedInvestigationId) {
      setError('Seleziona un’indagine prima di esportare.')
      return
    }
    try {
      const report = await api<Record<string, unknown>>(`/api/v1/investigations/${selectedInvestigationId}/report`)
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `mosaic-report-${selectedInvestigationId}.json`
      anchor.click()
      URL.revokeObjectURL(url)
      setNotice('Report JSON esportato con indice di provenienza.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Export JSON non riuscito.')
    }
  }

  async function exportReport() {
    if (!selectedInvestigationId) {
      setError('Seleziona un’indagine prima di esportare.')
      return
    }
    try {
      const response = await fetch(API + `/api/v1/investigations/${selectedInvestigationId}/report/export`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'X-MOSAIC-Installation-ID': installationId.trim()
        }
      })
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}))
        throw new Error(payload.detail || 'Export non autorizzato o non disponibile.')
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `mosaic-report-${selectedInvestigationId}.zip`
      anchor.click()
      URL.revokeObjectURL(url)
      setNotice('Pacchetto report esportato con manifest e hash SHA-256.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Export non riuscito.')
    }
  }

  async function exportReportDocument(format: 'pdf' | 'docx') {
    if (!selectedInvestigationId) return
    try {
      const response = await fetch(API + `/api/v1/investigations/${selectedInvestigationId}/report/export/${format}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'X-MOSAIC-Installation-ID': installationId.trim()
        }
      })
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}))
        throw new Error(payload.detail || 'Export non autorizzato o non disponibile.')
      }
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `mosaic-report-${selectedInvestigationId}.${format}`
      anchor.click()
      URL.revokeObjectURL(url)
      setNotice(`Report ${format.toUpperCase()} esportato. Classificazione e audit sono preservati.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Export documento non riuscito.')
    }
  }

  async function loadRetentionWorkspace() {
    try {
      const [policies, holds, deletions] = await Promise.all([
        api<typeof retentionPolicies>('/api/v1/retention/policies'),
        api<typeof legalHolds>('/api/v1/retention/legal-holds'),
        api<typeof deletionEntries>('/api/v1/retention/deletion-registry')
      ])
      setRetentionPolicies(policies)
      setLegalHolds(holds)
      setDeletionEntries(deletions)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Impossibile caricare le politiche di conservazione.')
    }
  }

  async function saveRetentionPolicy(event: FormEvent) {
    event.preventDefault()
    if (!retentionReason.trim()) return
    try {
      await api('/api/v1/retention/policies', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope_type: 'installation',
          scope_id: null,
          data_category: retentionCategory,
          retention_days: retentionDays.trim() ? Number(retentionDays) : null,
          enabled: true,
          reason: retentionReason
        })
      })
      setRetentionReason('')
      await loadRetentionWorkspace()
      setNotice('Politica di conservazione aggiornata. Nessun dato è stato cancellato.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Salvataggio politica non riuscito.')
    }
  }

  async function createInvestigationLegalHold(event: FormEvent) {
    event.preventDefault()
    if (!selectedInvestigationId || !holdReason.trim()) return
    try {
      await api('/api/v1/retention/legal-holds', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope_type: 'investigation',
          scope_id: selectedInvestigationId,
          reason: holdReason
        })
      })
      setHoldReason('')
      await loadRetentionWorkspace()
      setNotice('Legal hold attivato. Le cancellazioni registrate per questa indagine sono sospese.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Creazione legal hold non riuscita.')
    }
  }

  async function releaseLegalHold(id: string) {
    try {
      await api(`/api/v1/retention/legal-holds/${id}/release`, { method: 'POST' })
      await loadRetentionWorkspace()
      setNotice('Legal hold rilasciato. Le voci bloccate richiedono una nuova valutazione manuale.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Rilascio legal hold non riuscito.')
    }
  }

  const filteredInvestigations = useMemo(() => investigations.filter(item =>
    (item.title + ' ' + item.description).toLowerCase().includes(query.toLowerCase())
  ), [investigations, query])

  const activeCount = investigations.filter(item => item.status !== 'closed' && item.status !== 'archived').length

  if (!token || !user) {
    return (
      <div className="pg-login-shell">
        <div className="pg-login-card">
          <div className="pg-brand"><div className="pg-brand-mark">M</div><div><strong>MOSAIC</strong><small>BY CYBER AWARE</small></div></div>
          <div className="pg-eyebrow">INTELLIGENCE PLATFORM / ACCOUNT</div>
          <h1>{authMode === 'register' ? 'Crea il tuo account' : authMode === 'forgot' ? 'Recupera l’accesso' : authMode === 'verify' ? 'Verifica email' : authMode === 'reset' ? 'Nuova password' : 'Benvenuto in MOSAIC'}<span>.</span></h1>
          <p className="pg-muted">{authMode === 'register' ? 'La registrazione può essere disabilitata dall’amministratore. L’account verificato necessita comunque di un invito per accedere a un’organizzazione.' : authMode === 'forgot' ? 'Inserisci l’indirizzo associato all’account. Se esiste, riceverai un collegamento sicuro.' : authMode === 'verify' ? 'Conferma l’indirizzo email per attivare l’identità.' : authMode === 'reset' ? 'Il collegamento è monouso e scade dopo 30 minuti.' : 'Accedi al tuo ambiente investigativo protetto.'}</p>
          {error && <div className="pg-alert error">{error}</div>}
          {notice && <div className="pg-alert success">{notice}</div>}
          <div className="pg-form">
            <label>ID installazione</label>
            <input value={installationId} onChange={event => setInstallationId(event.target.value)} placeholder="UUID installazione" required />
          </div>

          {authMode === 'login' && <>
            <form onSubmit={login} className="pg-form">
              <label>Email</label>
              <input type="email" autoComplete="username" value={email} onChange={event => setEmail(event.target.value)} placeholder="nome@azienda.it" required />
              <label>Password</label>
              <input type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required />
              <label>Codice MFA TOTP <span className="pg-muted">(se configurato)</span></label>
              <input inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={otp} onChange={event => setOtp(event.target.value.replace(/\D/g, '').slice(0, 6))} placeholder="000000" />
              <label>Codice di recupero <span className="pg-muted">(in alternativa al TOTP)</span></label>
              <input autoComplete="off" maxLength={64} value={recoveryCode} onChange={event => setRecoveryCode(event.target.value)} placeholder="Codice monouso" />
              <button className="pg-primary" type="submit" disabled={busy}>{busy ? 'Accesso in corso…' : <><KeyRound size={16}/> Accedi</>}</button>
            </form>
            <div className="pg-auth-links">
              <button type="button" onClick={() => { setError(''); setNotice(''); setAuthMode('register') }}>Crea account</button>
              <button type="button" onClick={() => { setError(''); setNotice(''); setAuthMode('forgot') }}>Password dimenticata?</button>
              <button type="button" disabled={busy || !email.trim()} onClick={() => void resendVerification()}>Invia di nuovo la verifica email</button>
            </div>
          </>}

          {authMode === 'register' && <form onSubmit={submitRegistration} className="pg-form">
            <label>Nome visualizzato</label>
            <input value={registrationName} onChange={event => setRegistrationName(event.target.value)} minLength={2} maxLength={160} required />
            <label>Email</label>
            <input type="email" autoComplete="email" value={email} onChange={event => setEmail(event.target.value)} required />
            <label>Password (almeno 12 caratteri)</label>
            <input type="password" autoComplete="new-password" value={password} onChange={event => setPassword(event.target.value)} minLength={12} maxLength={256} required />
            <button className="pg-primary" type="submit" disabled={busy}>{busy ? 'Creazione…' : 'Crea account'}</button>
            <button className="pg-secondary" type="button" onClick={() => setAuthMode('login')}>Torna all’accesso</button>
          </form>}

          {authMode === 'forgot' && <form onSubmit={submitForgotPassword} className="pg-form">
            <label>Email dell’account</label>
            <input type="email" autoComplete="email" value={email} onChange={event => setEmail(event.target.value)} required />
            <button className="pg-primary" type="submit" disabled={busy}>{busy ? 'Invio…' : 'Invia istruzioni'}</button>
            <button className="pg-secondary" type="button" onClick={() => setAuthMode('login')}>Torna all’accesso</button>
          </form>}

          {authMode === 'verify' && <div className="pg-form">
            <button className="pg-primary" type="button" disabled={busy || !resetToken} onClick={() => void submitEmailVerification()}>{busy ? 'Verifica…' : 'Conferma indirizzo email'}</button>
            <button className="pg-secondary" type="button" onClick={() => setAuthMode('login')}>Torna all’accesso</button>
          </div>}

          {authMode === 'reset' && <form onSubmit={submitPasswordReset} className="pg-form">
            <label>Nuova password</label>
            <input type="password" autoComplete="new-password" value={resetPassword} onChange={event => setResetPassword(event.target.value)} minLength={12} maxLength={256} required />
            <label>Conferma nuova password</label>
            <input type="password" autoComplete="new-password" value={confirmResetPassword} onChange={event => setConfirmResetPassword(event.target.value)} minLength={12} maxLength={256} required />
            <button className="pg-primary" type="submit" disabled={busy || !resetToken}>{busy ? 'Aggiornamento…' : 'Reimposta password'}</button>
            <button className="pg-secondary" type="button" onClick={() => setAuthMode('login')}>Torna all’accesso</button>
          </form>}

          <div className="pg-login-foot"><ShieldCheck size={16}/> Sessioni revocabili · MFA · Controlli lato server</div>
          <p className="pg-small">La sessione non viene salvata in localStorage. Ricaricando la pagina dovrai autenticarti di nuovo.</p>
        </div>
      </div>
    )
  }

  return (
    <div className="pg-shell">
      <aside className="pg-sidebar">
        <div className="pg-brand"><div className="pg-brand-mark">M</div><div><strong>MOSAIC</strong><small>BY CYBER AWARE</small></div></div>
        <div className="pg-workspace"><span className="pg-avatar">CA</span><div><b>Workspace</b><small>PostgreSQL environment</small></div></div>
        <div className="pg-nav-group"><label>WORKSPACE</label>
          {[
            ['Overview', LayoutDashboard], ['Investigations', FolderKanban],
            ['Evidence vault', Archive], ['Knowledge graph', GitBranch],
            ['Modules & Jobs', Workflow], ['Reports & Search', FileSearch],
            ['Collaboration', Users], ['Teams & Units', Users], ['Classification', ShieldCheck], ['Organization Security', KeyRound],
            ['Audit Integrity', Activity], ['Operations DLQ', AlertTriangle], ['Retention & Legal Hold', ShieldCheck], ['Account Security', LockKeyhole]
          ].map(([label, Icon]) => {
            const IconComponent = Icon as typeof LayoutDashboard
            return <button key={label as string} className={view === label ? 'pg-nav active' : 'pg-nav'} onClick={() => { setView(label as string); if (label === 'Modules & Jobs') void loadWorkers(); if (label === 'Collaboration') void loadCollaboration(selectedInvestigationId); if (label === 'Classification') void loadClassification(selectedInvestigationId); if (label === 'Organization Security') void loadOrganizationMembers(selectedOrganizationId); if (label === 'Teams & Units') void loadTeams(selectedOrganizationId); if (label === 'Audit Integrity') setAuditReport(null); if (label === 'Operations DLQ') void loadDeadLetters(); if (label === 'Retention & Legal Hold') void loadRetentionWorkspace(); if (label === 'Account Security') void loadTotpStatus() }}>
              <IconComponent size={17}/>{label as string}
              {label === 'Investigations' && <span className="pg-count">{investigations.length}</span>}
            </button>
          })}
        </div>
        <div className="pg-side-bottom">
          <div className="pg-security"><ShieldCheck size={17}/><b>Security controls</b><p>Autorizzazioni verificate lato server. Dati classificati e auditati.</p></div>
          <div className="pg-profile"><span className="pg-avatar">{user.display_name.slice(0, 2).toUpperCase()}</span><div><b>{user.display_name}</b><small>{user.mfa_verified ? 'MFA verificata' : 'Sessione autenticata'}</small></div></div>
          <button className="pg-nav logout" onClick={logout}><LogOut size={16}/> Esci</button>
        </div>
      </aside>

      <main className="pg-main">
        <header className="pg-topbar">
          <div>Workspace <ChevronRight size={13}/> <b>{view}</b></div>
          <div className="pg-top-actions"><span className={apiOnline ? 'pg-online' : 'pg-offline'}><i/>{apiOnline ? 'PostgreSQL API' : 'API offline'}</span><button className="pg-icon-btn" onClick={() => void loadWorkspace()} title="Aggiorna"><RefreshCw size={16}/></button><button className="pg-icon-btn" title="Notifiche"><Bell size={16}/></button></div>
        </header>

        <div className="pg-content">
          {error && <div className="pg-alert error"><X size={15}/>{error}<button onClick={() => setError('')}><X size={14}/></button></div>}
          {notice && <div className="pg-alert success"><CheckCircle2 size={15}/>{notice}<button onClick={() => setNotice('')}><X size={14}/></button></div>}
          {acceptOrganizationInviteToken && <section className="pg-panel" style={{ marginBottom: 18 }}>
            <div className="pg-panel-head"><div><h2>Invito organizzativo ricevuto</h2><p>Conferma con l’account destinatario per entrare nell’organizzazione. Il token è monouso.</p></div><CheckCircle2 size={18}/></div>
            <form className="pg-stack-form" onSubmit={acceptOrganizationInvitation}>
              <label>Token invito<textarea required minLength={30} value={acceptOrganizationInviteToken} onChange={event=>setAcceptOrganizationInviteToken(event.target.value)} /></label>
              <button className="pg-primary compact" type="submit" disabled={acceptOrganizationInviteToken.trim().length<30}>Accetta invito</button>
            </form>
          </section>}

          {view === 'Account Security' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">IDENTITY / CREDENTIALS</div><h1>Sicurezza account<span>.</span></h1><p>Aggiorna la password e revoca le sessioni già aperte.</p></div></section>
            <section className="pg-panel" style={{ maxWidth: 620, marginBottom: 18 }}>
              <div className="pg-panel-head"><div><h2>Autenticazione a più fattori (TOTP)</h2><p>{mfaRecoveryUsed ? 'Accesso effettuato con un codice di recupero: sostituisci ora il dispositivo MFA.' : totpConfigured ? 'MFA configurata e attiva.' : totpRequired ? 'Obbligatoria per il ruolo Owner/Admin: completa la configurazione prima di accedere alle funzioni operative.' : 'Aggiungi un secondo fattore per proteggere il tuo account.'}</p></div><Fingerprint size={19}/></div>
              {totpConfigured && !mfaRecoveryUsed ? <div className="pg-alert success"><CheckCircle2 size={16}/> MFA TOTP attiva per questo account.</div> : <>
                {!totpSecret ? <button className="pg-primary compact" type="button" disabled={busy} onClick={() => void startTotpEnrollment()}><Fingerprint size={15}/> {mfaRecoveryUsed ? 'Sostituisci autenticatore' : 'Configura MFA TOTP'}</button> : <>
                  <p className="pg-disclaimer">Inserisci questo segreto nell'app di autenticazione. Viene mostrato una sola volta: conservalo in modo sicuro e non condividerlo.</p>
                  <label>Segreto TOTP</label><code className="pg-secret-value">{totpSecret}</code>
                  <label>URI per app compatibili</label><code className="pg-secret-value">{totpUri}</code>
                  <form className="pg-stack-form" onSubmit={verifyTotpEnrollment}>
                    <label>Codice a 6 cifre<input inputMode="numeric" autoComplete="one-time-code" maxLength={6} required value={totpCode} onChange={event => setTotpCode(event.target.value.replace(/\\D/g, '').slice(0, 6))}/></label>
                    <button className="pg-primary compact" type="submit" disabled={busy || totpCode.length !== 6}><CheckCircle2 size={15}/> Verifica e attiva MFA</button>
                  </form>
                </>}
              </>}
            </section>
            {mfaRecoveryUsed && <div className="pg-alert error">Hai effettuato l'accesso con un codice di recupero. Prima di continuare devi configurare un nuovo autenticatore.</div>}
            {recoveryCodes.length > 0 && <section className="pg-panel" style={{ maxWidth: 620, marginBottom: 18 }}>
              <div className="pg-panel-head"><div><h2>Codici di recupero</h2><p>Salvali subito in un luogo sicuro e separato dal dispositivo. Ogni codice può essere usato una sola volta.</p></div><KeyRound size={19}/></div>
              <div className="pg-recovery-grid">{recoveryCodes.map((code, index) => <code key={index}>{code}</code>)}</div>
              <p className="pg-disclaimer">Questi codici vengono mostrati una sola volta. Se perdi questa schermata non sarà possibile recuperarli: dovrai rigenerarli tramite una nuova procedura MFA autenticata.</p>
              <button className="pg-primary compact" type="button" onClick={() => { setRecoveryCodes([]); setView('Overview'); void loadWorkspace() }}>Ho salvato i codici</button>
            </section>}
            <section className="pg-panel" style={{ maxWidth: 620 }}>
              <div className="pg-panel-head"><div><h2>Cambia password</h2><p>È richiesta la password attuale. Se MFA è attiva, serve una sessione verificata con MFA.</p></div><LockKeyhole size={19}/></div>
              <form className="pg-stack-form" onSubmit={changePassword}>
                <label>Password attuale<input type="password" autoComplete="current-password" required maxLength={256} value={currentPassword} onChange={event => setCurrentPassword(event.target.value)} /></label>
                <label>Nuova password<input type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={newPassword} onChange={event => setNewPassword(event.target.value)} /></label>
                <label>Conferma nuova password<input type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={confirmNewPassword} onChange={event => setConfirmNewPassword(event.target.value)} /></label>
                <p className="pg-disclaimer">La password deve contenere almeno 12 caratteri. Dopo il cambio tutte le sessioni attive, inclusa questa, vengono revocate e dovrai effettuare nuovamente l'accesso.</p>
                <button className="pg-primary compact" type="submit" disabled={busy || !currentPassword || !newPassword || !confirmNewPassword}><LockKeyhole size={15}/> Aggiorna password</button>
              </form>
            </section>
          </>}
          {view === 'Overview' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">INVESTIGATION OPERATIONS</div><h1>Benvenuto, {user.display_name}<span>.</span></h1><p>Panoramica delle indagini e delle attività autorizzate.</p></div><button className="pg-primary compact" onClick={() => setModal(true)}><Plus size={16}/> Nuova indagine</button></section>
            <div className="pg-stats">
              <div><span><FolderKanban size={17}/></span><b>{investigations.length}</b><small>Indagini totali</small></div>
              <div><span><Activity size={17}/></span><b>{activeCount}</b><small>Indagini attive</small></div>
              <div><span><Fingerprint size={17}/></span><b>{evidence.length}</b><small>Reperti (indagine selezionata)</small></div>
              <div><span><Users size={17}/></span><b>{organizations.length}</b><small>Organizzazioni</small></div>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Indagini recenti</h2><p>Elenco limitato alle risorse a cui hai accesso.</p></div><button className="pg-secondary" onClick={() => setView('Investigations')}>Apri tutte <ChevronRight size={14}/></button></div>
              {investigations.length === 0 ? <div className="pg-empty"><FolderKanban size={25}/><b>Nessuna indagine</b><p>Crea la prima indagine in una delle tue organizzazioni.</p><button className="pg-primary compact" onClick={() => setModal(true)}><Plus size={15}/> Crea indagine</button></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>INDAGINE</th><th>STATO</th><th>RUOLO</th><th>CREATA</th></tr></thead><tbody>
                  {investigations.slice(0, 6).map(item => <tr key={item.id} onClick={() => { setSelectedInvestigationId(item.id); setView('Investigations') }}><td><b>{item.title}</b><small>{item.description || 'Nessuna descrizione'}</small></td><td><span className="pg-status">{item.status}</span></td><td>{item.role || '—'}</td><td>{formatDate(item.created_at)}</td></tr>)}
                </tbody></table></div>}
            </section>
          </>}

          {view === 'Investigations' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">WORKSPACE / INVESTIGATIONS</div><h1>Indagini<span>.</span></h1><p>Ogni indagine possiede un proprietario e uno scope di accesso indipendente.</p></div><button className="pg-primary compact" onClick={() => setModal(true)}><Plus size={16}/> Nuova indagine</button></section>
            <div className="pg-toolbar"><div className="pg-search"><Search size={16}/><input placeholder="Cerca indagine…" value={query} onChange={event => setQuery(event.target.value)}/></div><button className="pg-secondary" onClick={() => void loadWorkspace()}><RefreshCw size={14}/> Aggiorna</button></div>
            <div className="pg-investigation-grid">
              {filteredInvestigations.map(item => <button key={item.id} className={selectedInvestigationId === item.id ? 'pg-investigation-card selected' : 'pg-investigation-card'} onClick={() => setSelectedInvestigationId(item.id)}>
                <div className="pg-card-top"><span><FolderKanban size={17}/></span><small>{item.role || 'Partecipante'}</small></div>
                <h3>{item.title}</h3><p>{item.description || 'Nessuna descrizione disponibile.'}</p>
                <div className="pg-card-foot"><span>{item.status}</span><span>{item.classification_level}</span><span>{item.autonomy_mode}</span></div>
              </button>)}
              {filteredInvestigations.length === 0 && <div className="pg-empty"><FolderKanban size={24}/><b>Nessun risultato</b><p>Non risultano indagini per questa ricerca.</p></div>}
            </div>
            {selectedInvestigation && <div className="pg-panel pg-selected"><div className="pg-panel-head"><div><h2>{selectedInvestigation.title}</h2><p>Dettaglio selezionato · {selectedInvestigation.id}</p></div><span className="pg-status">{selectedInvestigation.role}</span></div><div className="pg-details"><div><small>Classificazione</small><b>{selectedInvestigation.classification_level}</b></div><div><small>Autonomia</small><b>{selectedInvestigation.autonomy_mode}</b></div><div><small>Versione</small><b>{selectedInvestigation.version}</b></div></div><div className="pg-actions"><button className="pg-secondary" onClick={() => setView('Evidence vault')}><Archive size={14}/> Reperti</button><button className="pg-secondary" onClick={() => setView('Knowledge graph')}><GitBranch size={14}/> Knowledge graph</button></div></div>}
          </>}

          {view === 'Evidence vault' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">DIGITAL FORENSICS / EVIDENCE</div><h1>Evidence Vault<span>.</span></h1><p>Originali immutabili, acquisizioni distinte, hash e provenienza.</p></div><div className="pg-counter"><Fingerprint size={18}/><b>{evidence.length}</b><small>reperti nell’indagine</small></div></section>
            <div className="pg-panel pg-upload-panel"><div className="pg-panel-head"><div><h2>Nuovo reperto</h2><p>Limite di sviluppo: 25 MB per file. Storage filesystem per sviluppo o bucket S3-compatible versionato, secondo configurazione.</p></div><span className="pg-status">SHA-256</span></div>
              <form className="pg-upload-form" onSubmit={uploadEvidence}>
                <label>Indagine<select value={selectedInvestigationId} onChange={event => setSelectedInvestigationId(event.target.value)} required><option value="">Seleziona un’indagine</option>{investigations.map(item => <option value={item.id} key={item.id}>{item.title}</option>)}</select></label>
                <label>File originale<input type="file" onChange={event => setSelectedFile(event.target.files?.[0] || null)} required/></label>
                <label>Note analista<textarea rows={2} maxLength={5000} value={evidenceNotes} onChange={event => setEvidenceNotes(event.target.value)} placeholder="Provenienza, contesto e osservazioni…"/></label>
                <button className="pg-primary compact" type="submit" disabled={busy || !selectedFile || !selectedInvestigationId}><Upload size={15}/> {busy ? 'Caricamento…' : 'Carica reperto'}</button>
              </form>
            </div>
            <section className="pg-panel"><div className="pg-panel-head"><div><h2>Reperti archiviati</h2><p>{selectedInvestigation?.title || 'Seleziona un’indagine'}</p></div><button className="pg-secondary" onClick={() => void loadInvestigationData(selectedInvestigationId)}><RefreshCw size={14}/> Aggiorna</button></div>
              {evidence.length === 0 ? <div className="pg-empty"><Archive size={25}/><b>Nessun reperto</b><p>Carica un file nell’indagine selezionata.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>FILE</th><th>STORAGE</th><th>SHA-256</th><th>STATO</th><th>DIMENSIONE</th><th>AZIONI</th></tr></thead><tbody>
                  {evidence.map(item => <tr key={item.id}><td><b>{item.filename || item.title}</b><small>{item.description || item.id}</small></td><td><span className="pg-status">{item.storage_backend === 's3' ? 'S3' : 'FILESYSTEM'}</span></td><td><code>{item.sha256 || '—'}</code></td><td><span className="pg-status">{item.status}</span></td><td>{formatSize(item.size_bytes)}</td><td><div className="pg-row-actions"><button onClick={() => void verifyEvidence(item.id)} disabled={busy} title="Verifica hash"><ShieldCheck size={15}/></button><button onClick={() => void inspectEvidenceProvenance(item.id)} title="Provenienza e catena di custodia"><Fingerprint size={15}/></button><button onClick={() => void downloadEvidence(item)} title="Scarica"><Download size={15}/></button></div></td></tr>)}
                </tbody></table></div>}
              {provenanceEvidenceId && evidenceProvenance && <div className="pg-provenance"><div className="pg-panel-head"><div><h3>Provenienza e catena di custodia</h3><p>Dettagli dell’acquisizione, versioni, validazioni ed eventi verificabili.</p></div><button className="pg-secondary" onClick={()=>{setProvenanceEvidenceId('');setEvidenceProvenance(null);setEvidenceAnnotations([]);setAnnotationContent('');setDerivativeSourceFileId('');setDerivativeFile(null)}}>Chiudi</button></div><div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>FILE / VERSIONE</th><th>TIPO</th><th>SHA-256</th><th>DIMENSIONE</th><th>AZIONE</th></tr></thead><tbody>{((evidenceProvenance.files as Array<{id:string;file_role:string;version:number;original_filename:string;content_hash:string;size_bytes:number;created_at:string}> | undefined) || []).map(file => <tr key={file.id}><td><b>{file.original_filename}</b><small>v{file.version} · {formatDate(file.created_at)}</small></td><td><span className="pg-status">{file.file_role}</span></td><td><code>{file.content_hash}</code></td><td>{formatSize(file.size_bytes)}</td><td><button className="pg-secondary compact" onClick={() => void downloadVerifiedEvidenceFile(provenanceEvidenceId, file).catch(error => setError(error instanceof Error ? error.message : 'Download non riuscito.'))}><Download size={14}/> Scarica e verifica</button></td></tr>)}</tbody></table></div>
                {(() => {
                  const lineageFiles = (evidenceProvenance.files as Array<{id:string;file_role:string;original_file_id:string|null;version:number;original_filename:string;content_hash:string;size_bytes:number;created_at:string}> | undefined) || []
                  const transformations = (evidenceProvenance.transformations as Array<{id:string;input_file_id:string;output_file_id:string;tool_name:string;tool_version:string;configuration_sha256:string;notes:string;actor_reference:string;created_at:string;execution_attestation:string}> | undefined) || []
                  const lineageIntegrity = evidenceProvenance.transformation_lineage_integrity as {valid:boolean;issues:Array<{code:string;file_id?:string;transformation_id?:string}>;meaning:string} | undefined
                  const fileNames = new Map(lineageFiles.map(item => [item.id, item.original_filename]))
                  const transformationByOutput = new Map(transformations.map(item => [item.output_file_id, item]))
                  return <div className="pg-annotation-area">
                    <div className="pg-panel-head">
                      <div><h3>Genealogia dei file</h3><p>Le relazioni input/output sono registrate separatamente dai riferimenti all’originale e non possono essere modificate o eliminate via database.</p></div>
                      <span className="pg-status">{lineageIntegrity ? (lineageIntegrity.valid ? 'LINEAGE VERIFICATA' : 'LINEAGE DA REVISIONARE') : 'LINEAGE NON DISPONIBILE'}</span>
                    </div>
                    {lineageIntegrity && !lineageIntegrity.valid && <div className="pg-warning"><b>Incongruenze rilevate</b>{lineageIntegrity.issues.map((issue,index)=><small key={issue.code + index}>{issue.code.replace(/_/g, ' ')} · {issue.file_id || issue.transformation_id || 'riferimento non disponibile'}</small>)}</div>}
                    <p>{lineageIntegrity?.meaning || 'Verifica della genealogia non disponibile.'}</p>
                    <div className="pg-module-list">
                      {lineageFiles.map(item => {
                        const transformation = transformationByOutput.get(item.id)
                        return <article className="pg-module" key={item.id}>
                          <div><b>{item.file_role === 'original' ? 'ORIGINALE' : 'DERIVATO'} · {item.original_filename}</b>
                            <small>{transformation ? 'Derivato da: ' + (fileNames.get(transformation.input_file_id) || transformation.input_file_id) : 'File sorgente iniziale'} · v{item.version}</small>
                            <small>SHA-256: {item.content_hash}</small>
                            {transformation && <small>Tool: {transformation.tool_name} {transformation.tool_version} · {formatDate(transformation.created_at)} · Operatore: {transformation.actor_reference}</small>}
                          </div>
                        </article>
                      })}
                    </div>
                  </div>
                })()}
                <div className="pg-annotation-area">
                  <h3>Registra un file derivato</h3>
                  <p>Carica un output già prodotto da uno strumento esterno. MOSAIC ne calcola l’hash e registra la provenienza; non esegue il programma indicato.</p>
                  <form className="pg-stack-form" onSubmit={registerEvidenceDerivative}>
                    <label>File sorgente<select required value={derivativeSourceFileId} onChange={event => setDerivativeSourceFileId(event.target.value)}>
                      <option value="">Seleziona il file da cui deriva</option>
                      {((evidenceProvenance.files as Array<{id:string;file_role:string;original_filename:string}> | undefined) || []).map(item => <option key={item.id} value={item.id}>{item.original_filename} · {item.file_role}</option>)}
                    </select></label>
                    <label>File derivato<input type="file" required onChange={event => setDerivativeFile(event.target.files?.[0] || null)}/></label>
                    <label>Strumento utilizzato<input required maxLength={120} value={derivativeToolName} onChange={event => setDerivativeToolName(event.target.value)} placeholder="Nome applicazione o tool"/></label>
                    <label>Versione dello strumento<input required maxLength={80} value={derivativeToolVersion} onChange={event => setDerivativeToolVersion(event.target.value)} placeholder="es. 1.2.0"/></label>
                    <label>Configurazione JSON<textarea rows={4} required maxLength={12000} value={derivativeConfigurationJson} onChange={event => setDerivativeConfigurationJson(event.target.value)} placeholder='{"mode":"extract","options":{}}'/></label>
                    <small>Il browser calcola lo SHA-256 del JSON canonico e invia il digest al server. Il contenuto della configurazione non viene archiviato in questo record.</small>
                    {derivativeConfigurationHash && <small>Ultimo digest calcolato: <code>{derivativeConfigurationHash}</code></small>}
                    <label>Note della trasformazione<textarea rows={2} maxLength={5000} value={derivativeNotes} onChange={event => setDerivativeNotes(event.target.value)} placeholder="Parametri e motivazione della trasformazione…"/></label>
                    <button className="pg-primary compact" type="submit" disabled={derivativeSubmitting || !derivativeFile || !derivativeSourceFileId || !derivativeToolName.trim() || !derivativeToolVersion.trim()}>
                      <Upload size={14}/>{derivativeSubmitting ? 'Registrazione…' : 'Registra derivato'}
                    </button>
                  </form>
                  <h4>Trasformazione integrata</h4>
                  <p>Esegue la normalizzazione UTF-8 tramite il runner Docker configurato: rimuove il BOM se presente e converte CRLF/CR in LF. Non modifica il file sorgente.</p>
                  <button className="pg-primary compact" type="button" onClick={() => void executeBuiltinTextNormalization()} disabled={derivativeSubmitting || !derivativeSourceFileId}>
                    <ShieldCheck size={14}/>{derivativeSubmitting ? 'Esecuzione…' : 'Esegui normalizzazione UTF-8'}
                  </button>
                </div>
                <div className="pg-annotation-area"><h3>Annotazioni forensi</h3><p>Separa fatti osservati, interpretazioni e opinioni. Le annotazioni sono append-only: per correggere un testo aggiungi una nuova annotazione esplicativa.</p>
                  <form className="pg-stack-form" onSubmit={createEvidenceAnnotation}>
                    <label>Tipo<select value={annotationType} onChange={event=>setAnnotationType(event.target.value)}><option value="fact">Fatto osservato</option><option value="interpretation">Interpretazione</option><option value="opinion">Opinione</option></select></label>
                    <label>Contenuto<textarea rows={3} maxLength={12000} value={annotationContent} onChange={event=>setAnnotationContent(event.target.value)} placeholder="Descrivi l'osservazione o l'interpretazione, indicando il contesto…"/></label>
                    <button className="pg-primary compact" type="submit" disabled={!annotationContent.trim()}>Aggiungi annotazione</button>
                  </form>
                  {evidenceAnnotations.length===0 ? <p className="pg-muted">Nessuna annotazione registrata.</p> : <div className="pg-annotation-list">{evidenceAnnotations.map(note=><article key={note.id}><div><b>{note.annotation_type==='fact'?'Fatto':note.annotation_type==='interpretation'?'Interpretazione':'Opinione'}</b><small>{note.actor_reference} · {formatDate(note.created_at)}</small></div><p>{note.content}</p></article>)}</div>}
                </div></div>}
            </section>
            <section className="pg-panel pg-annotation-area">
              <div className="pg-panel-head">
                <div><h2>Recupero controllato dello storage</h2><p>Procedura riservata a Owner con MFA. Elenca gli intenti non ancora associati a un file e permette l’adozione solo dopo verifica completa.</p></div>
                <button className="pg-secondary" type="button" onClick={() => void loadStorageRecoveryCandidates()} disabled={recoveryBusy}>
                  <RefreshCw size={14}/>{recoveryBusy ? 'Verifica…' : 'Carica candidati'}
                </button>
              </div>
              {storageRecoveryCandidates.length === 0
                ? <p className="pg-muted">Nessun candidato caricato. La consultazione è in sola lettura e non modifica lo storage.</p>
                : <form className="pg-stack-form" onSubmit={recoverStorageWriteIntent}>
                    <label>Intento da recuperare
                      <select value={selectedRecoveryIntentId} onChange={event => { setSelectedRecoveryIntentId(event.target.value); setRecoveryStorageVersionId('') }} required>
                        {storageRecoveryCandidates.map(item => <option key={item.intent_id} value={item.intent_id}>
                          {item.storage_backend.toUpperCase()} · {item.tool_name} {item.tool_version} · {item.intent_id.slice(0, 8)}
                        </option>)}
                      </select>
                    </label>
                    {(() => {
                      const candidate = storageRecoveryCandidates.find(item => item.intent_id === selectedRecoveryIntentId)
                      if (!candidate) return null
                      return <div className="pg-module">
                        <div>
                          <b>{candidate.status.replace(/_/g, ' ')}</b>
                          <small>Chiave: <code>{candidate.storage_key}</code></small>
                          <small>SHA-256 atteso: <code>{candidate.expected_sha256}</code></small>
                          <small>Dimensione attesa: {formatSize(candidate.expected_size_bytes)} · Indagine: {candidate.evidence_id}</small>
                        </div>
                      </div>
                    })()}
                    {storageRecoveryCandidates.find(item => item.intent_id === selectedRecoveryIntentId)?.storage_backend === 's3' &&
                      <label>VersionId S3 esatto<input value={recoveryStorageVersionId} onChange={event => setRecoveryStorageVersionId(event.target.value)} maxLength={1024} required placeholder="VersionId restituito dal provider"/></label>}
                    <label>Motivazione del recupero<textarea rows={2} minLength={10} maxLength={2000} value={recoveryNotes} onChange={event => setRecoveryNotes(event.target.value)} required placeholder="Spiega perché questo oggetto deve essere associato all’intento…"/></label>
                    <button className="pg-primary compact" type="submit" disabled={recoveryBusy || !selectedRecoveryIntentId || recoveryNotes.trim().length < 10 || (storageRecoveryCandidates.find(item => item.intent_id === selectedRecoveryIntentId)?.storage_backend === 's3' && !recoveryStorageVersionId.trim())}>
                      <ShieldCheck size={14}/>{recoveryBusy ? 'Verifica e registrazione…' : 'Verifica e recupera file'}
                    </button>
                  </form>}
              <p className="pg-muted">Il recupero non riscrive né cancella byte. Se digest, dimensione o VersionId non corrispondono, il server rifiuta l’operazione.</p>
            </section>
            <p className="pg-disclaimer">La corrispondenza SHA-256 prova l’integrità dei byte rispetto all’impronta registrata, non l’autenticità della fonte o la veridicità del contenuto.</p>
          </>}

          {view === 'Knowledge graph' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">ENTITY RESOLUTION / KNOWLEDGE GRAPH</div><h1>Knowledge Graph<span>.</span></h1><p>Entità e relazioni rimangono circoscritte alla singola indagine.</p></div><div className="pg-counter"><GitBranch size={18}/><b>{entities.length}</b><small>entità</small></div></section>
            <div className="pg-toolbar"><label className="pg-select-label">Indagine<select value={selectedInvestigationId} onChange={event => setSelectedInvestigationId(event.target.value)}><option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label><button className="pg-secondary" onClick={() => void loadInvestigationData(selectedInvestigationId)}><RefreshCw size={14}/> Aggiorna</button></div>
            <section className="pg-panel pg-network-panel">
              <div className="pg-panel-head"><div><h2>Mappa delle entità</h2><p>Vista sintetica del grafo: seleziona un nodo per aprire i suoi dati e le connessioni registrate.</p></div><span className="pg-status">{relationships.length} relazioni</span></div>
              {entities.length === 0 ? <div className="pg-empty"><GitBranch size={22}/><b>Il grafo è vuoto</b><p>Crea la prima entità per iniziare a costruire la mappa dell’indagine.</p></div> : <>
                <div className="pg-network-grid">
                  {entities.map(entity => {
                    const connected = relationships.filter(link => link.source_entity_id === entity.id || link.target_entity_id === entity.id)
                    return <button type="button" key={entity.id} className={selectedGraphEntityId === entity.id ? 'pg-network-node selected' : 'pg-network-node'} onClick={() => { setSelectedGraphEntityId(entity.id); setGraphCorrelations([]); setTemporalCorrelations([]); void loadEntityDetail(entity.id); void loadResolutionHistory(entity.id) }}>
                      <span className="pg-network-node-type">{entity.entity_type.replace(/_/g, ' ')}</span><b>{entity.display_label}</b><small>{entity.resolution_status} · v{entity.version}</small><span className="pg-network-node-links"><GitBranch size={12}/>{connected.length} connessioni</span>
                    </button>
                  })}
                </div>
                <div className="pg-network-legend"><span><i className="pg-dot active"/> Entità selezionata</span><span><i className="pg-dot"/> Entità disponibili</span><span>Le connessioni sono mostrate nel registro sottostante.</span></div>
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>SORGENTE</th><th>RELAZIONE</th><th>DESTINAZIONE</th><th>CONFIDENZA</th><th>STATO</th></tr></thead><tbody>
                  {relationships.map(link => <tr key={link.id}><td>{entities.find(item => item.id === link.source_entity_id)?.display_label || 'Entità non disponibile'}</td><td>{link.relationship_type}</td><td>{entities.find(item => item.id === link.target_entity_id)?.display_label || 'Entità non disponibile'}</td><td>{Math.round(link.confidence * 100)}%</td><td><span className="pg-status">{link.verification_status}</span></td></tr>)}
                  {relationships.length === 0 && <tr><td colSpan={5}>Nessuna relazione registrata. Usa il modulo di creazione per collegare due entità.</td></tr>}
                </tbody></table></div>
              </>}
            </section>
            <div className="pg-graph-grid">
              <section className="pg-panel"><div className="pg-panel-head"><div><h2>Nuova entità</h2><p>Le nuove entità restano sotto revisione.</p></div><Users size={18}/></div><form className="pg-stack-form" onSubmit={createEntity}><label>Tipo<select value={entityType} onChange={event => setEntityType(event.target.value)}><option value="person">Persona</option><option value="organization">Organizzazione</option><option value="domain">Dominio</option><option value="ip_address">Indirizzo IP</option><option value="account">Account</option><option value="location">Luogo</option><option value="other">Altro</option></select></label><label>Etichetta<input required value={entityLabel} onChange={event => setEntityLabel(event.target.value)} placeholder="Nome o identificativo"/></label><button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId}><Plus size={15}/> Crea entità</button></form></section>
              <section className="pg-panel">
               <div className="pg-panel-head"><div><h2>Analisi e correlazioni</h2><p>Seleziona un'entità per cercare identificativi condivisi o prossimità temporali.</p></div><Search size={18}/></div>
               <div className="pg-stack-form">
                 <label>Entità da analizzare<select value={selectedGraphEntityId} onChange={event => { setSelectedGraphEntityId(event.target.value); setGraphCorrelations([]); setTemporalCorrelations([]) }}><option value="">Seleziona entità</option>{entities.filter(item => item.resolution_status !== 'merged').map(item => <option key={item.id} value={item.id}>{item.display_label} · {item.entity_type}</option>)}</select></label>
                 <div className="pg-row-actions"><button className="pg-primary compact" onClick={() => void suggestGraphCorrelations()} disabled={!selectedGraphEntityId || graphAnalysisBusy}>Identificativi condivisi</button><label className="pg-select-label">Finestra (ore)<input type="number" min="1" max="720" value={temporalWindowHours} onChange={event => setTemporalWindowHours(event.target.value)}/></label><button className="pg-secondary" onClick={() => void loadTemporalCorrelations()} disabled={!selectedGraphEntityId || graphAnalysisBusy}>Analisi temporale</button></div>
               </div>
               {graphCorrelations.length > 0 && <div className="pg-table-wrap" style={{marginTop:14}}><table className="pg-table"><thead><tr><th>ENTITÀ CANDIDATA</th><th>PUNTEGGIO</th><th>METODO</th><th>STATO</th><th>REVISIONE</th></tr></thead><tbody>{graphCorrelations.map(item => <tr key={item.id}><td><b>{entities.find(entity => entity.id === item.candidate_entity_id)?.display_label || item.candidate_entity_id.slice(0, 12)}</b><small>{item.rationale}</small></td><td>{Math.round(item.score * 100)}%</td><td>{item.method}</td><td><span className="pg-status">{item.review_status}</span></td><td>{item.review_status === 'pending' ? <div className="pg-row-actions"><button title="Accetta" onClick={() => void reviewGraphCorrelation(item.id, 'accepted')}><CheckCircle2 size={14}/></button><button title="Rifiuta" onClick={() => void reviewGraphCorrelation(item.id, 'rejected')}><X size={14}/></button></div> : '—'}</td></tr>)}</tbody></table></div>}
               {temporalCorrelations.length > 0 && <div className="pg-module-list" style={{marginTop:14}}>{temporalCorrelations.map(item => <div className="pg-module" key={item.entity.id}><div><b>{item.entity.display_label}</b><small>{item.method} · {Math.round(item.score * 100)}% · {item.closest_delta_seconds}s di distanza · {item.matching_observation_pairs} coppie</small><p>{item.rationale}</p></div></div>)}</div>}
               <div className="pg-divider" />
               <div className="pg-panel-head"><div><h2>Risoluzione entità</h2><p>Unisci un duplicato a un’entità canonica senza cancellare i dati originali.</p></div><GitBranch size={18}/></div>
               <div className="pg-stack-form">
                 <label>Entità canonica<select value={mergeTargetEntityId} onChange={event => setMergeTargetEntityId(event.target.value)}><option value="">Seleziona destinazione</option>{entities.filter(item => item.id !== selectedGraphEntityId && item.resolution_status !== 'merged' && item.entity_type === entities.find(entity => entity.id === selectedGraphEntityId)?.entity_type).map(item => <option key={item.id} value={item.id}>{item.display_label}</option>)}</select></label>
                 <label>Motivazione<input value={mergeReason} onChange={event => setMergeReason(event.target.value)} minLength={8} maxLength={1000} placeholder="Motivo documentato dell’unione"/></label>
                 <div className="pg-row-actions"><button className="pg-primary compact" type="button" disabled={!selectedGraphEntityId || !mergeTargetEntityId || graphAnalysisBusy} onClick={() => void mergeSelectedEntity()}>Registra alias</button><button className="pg-secondary" type="button" disabled={!selectedGraphEntityId} onClick={() => void loadResolutionHistory(selectedGraphEntityId)}>Cronologia risoluzione</button></div>
               </div>
               {resolutionHistory.length > 0 && <div className="pg-module-list" style={{marginTop:14}}>{resolutionHistory.map(event => <div className="pg-module" key={event.id}><div><b>{event.operation.toUpperCase()} · {formatDate(event.occurred_at)}</b><small>{event.actor_reference} · SHA-256 {event.event_hash.slice(0,16)}…</small><p>{String(event.details.reason || event.details.display_label || 'Evento di risoluzione registrato.')}</p></div></div>)}</div>}
               <div className="pg-divider" />
               <div className="pg-panel-head"><div><h2>Identificativi dell’entità</h2><p>Aggiungi identificativi con un riferimento di provenienza verificabile.</p></div><Fingerprint size={18}/></div>
               <form className="pg-stack-form" onSubmit={addEntityIdentifier}>
                 <label>Entità selezionata<select value={selectedGraphEntityId} onChange={event => {setSelectedGraphEntityId(event.target.value);setEntityDetail(null);setSplitIdentifierIds([]);setSplitAttributeIds([]);setSplitObservationIds([])}}><option value="">Seleziona entità</option>{entities.filter(item => item.resolution_status !== 'merged').map(item => <option key={item.id} value={item.id}>{item.display_label}</option>)}</select></label>
                 <label>Tipo identificativo<input required maxLength={80} value={newIdentifierType} onChange={event => setNewIdentifierType(event.target.value)} placeholder="username, email, dominio…"/></label>
                 <label>Valore<input required maxLength={1024} value={newIdentifierValue} onChange={event => setNewIdentifierValue(event.target.value)} placeholder="Valore osservato"/></label>
                 <label>Riferimento di provenienza<input required maxLength={512} value={newIdentifierProvenance} onChange={event => setNewIdentifierProvenance(event.target.value)} placeholder="ID reperto, fonte o riferimento"/></label>
                 <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !selectedGraphEntityId}><Plus size={14}/> Aggiungi identificativo</button>
               </form>
               {entityDetail && <div className="pg-module-list">{entityDetail.identifiers.map(item => <div className="pg-module" key={item.id}><div><b>{item.identifier_type}: {item.value}</b><small>Provenienza: {item.provenance_reference}</small></div></div>)}</div>}
               <div className="pg-divider"/>
               <div className="pg-panel-head"><div><h2>Attributi dell’entità</h2><p>Registra proprietà strutturate mantenendo il riferimento alla fonte.</p></div><BookOpen size={18}/></div>
               <form className="pg-stack-form" onSubmit={addEntityAttribute}>
                 <label>Chiave attributo<input required maxLength={120} value={newAttributeKey} onChange={event => setNewAttributeKey(event.target.value)} placeholder="es. ruolo, descrizione, organizzazione"/></label>
                 <label>Valore<input required maxLength={4000} value={newAttributeValue} onChange={event => setNewAttributeValue(event.target.value)} placeholder="Valore osservato o documentato"/></label>
                 <label>Riferimento di provenienza<input required maxLength={512} value={newAttributeProvenance} onChange={event => setNewAttributeProvenance(event.target.value)} placeholder="ID reperto, fonte o riferimento"/></label>
                 <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !selectedGraphEntityId}><Plus size={14}/> Aggiungi attributo</button>
               </form>
               {entityDetail && <div className="pg-module-list">{entityDetail.attributes.map(item => <div className="pg-module" key={item.id}><div><b>{item.attribute_key}: {JSON.stringify(item.value)}</b><small>Provenienza: {item.provenance_reference}</small></div></div>)}</div>}
               <div className="pg-divider"/>
               <div className="pg-panel-head"><div><h2>Osservazioni forensi</h2><p>Registra un’osservazione collegandola a un reperto già acquisito e accessibile.</p></div><Activity size={18}/></div>
               <form className="pg-stack-form" onSubmit={addEntityObservation}>
                 <label>Reperto di riferimento<select required value={observationEvidenceId} onChange={event => setObservationEvidenceId(event.target.value)}><option value="">Seleziona reperto</option>{evidence.map(item => <option key={item.id} value={item.id}>{item.title} · {item.status} · {item.id.slice(0,8)}</option>)}</select></label>
                 <label>Classificazione<select value={observationKind} onChange={event => setObservationKind(event.target.value as 'raw' | 'interpretation' | 'suggestion')}><option value="raw">Dato osservato</option><option value="interpretation">Interpretazione</option><option value="suggestion">Ipotesi / suggerimento</option></select></label>
                 <label>Descrizione<textarea required rows={3} maxLength={12000} value={observationValue} onChange={event => setObservationValue(event.target.value)} placeholder="Descrivi ciò che è stato rilevato, separando fatti e interpretazioni…"/></label>
                 <label>Riferimento puntuale alla fonte<input required maxLength={512} value={observationSource} onChange={event => setObservationSource(event.target.value)} placeholder="Pagina, timestamp, percorso, sezione o ID annotazione"/></label>
                 <label>Confidenza (0–1)<input required type="number" min="0" max="1" step="0.05" value={observationConfidence} onChange={event => setObservationConfidence(event.target.value)}/></label>
                 <label>Data e ora dell’osservazione (facoltativa)<input type="datetime-local" value={observationDate} onChange={event => setObservationDate(event.target.value)}/></label>
                 <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !selectedGraphEntityId || evidence.length === 0}><Plus size={14}/> Registra osservazione</button>
               </form>
               {entityDetail && <div className="pg-module-list">{entityDetail.observations.map(item => <div className="pg-module" key={item.id}><div><b>{item.observation_kind.toUpperCase()} · {formatDate(item.observed_at)}</b><small>Reperto {item.evidence_id.slice(0,8)} · Fonte: {item.source_reference} · Confidenza {Math.round(item.confidence*100)}%</small><p>{JSON.stringify(item.value)}</p></div></div>)}</div>}
               <div className="pg-divider"/>
               <div className="pg-panel-head"><div><h2>Separazione selettiva</h2><p>Carica i record dell’entità e scegli soltanto quelli da trasferire in una nuova entità.</p></div><Users size={18}/></div>
               <div className="pg-stack-form">
                 <button className="pg-secondary" type="button" disabled={!selectedGraphEntityId} onClick={() => void loadEntityDetail(selectedGraphEntityId)}>Carica identificativi, attributi e osservazioni</button>
                 {entityDetail && <>
                   <b>Identificativi ({entityDetail.identifiers.length})</b>
                   {entityDetail.identifiers.map(item => <label key={item.id} className="pg-check-row"><input type="checkbox" checked={splitIdentifierIds.includes(item.id)} onChange={event => setSplitIdentifierIds(ids => event.target.checked ? [...ids,item.id] : ids.filter(id => id !== item.id))}/>{item.identifier_type}: {item.value} <small>{item.provenance_reference}</small></label>)}
                   <b>Attributi ({entityDetail.attributes.length})</b>
                   {entityDetail.attributes.map(item => <label key={item.id} className="pg-check-row"><input type="checkbox" checked={splitAttributeIds.includes(item.id)} onChange={event => setSplitAttributeIds(ids => event.target.checked ? [...ids,item.id] : ids.filter(id => id !== item.id))}/>{item.attribute_key}: {String(item.value)} <small>{item.provenance_reference}</small></label>)}
                   <b>Osservazioni accessibili ({entityDetail.observations.length})</b>
                   {entityDetail.observations.map(item => <label key={item.id} className="pg-check-row"><input type="checkbox" checked={splitObservationIds.includes(item.id)} onChange={event => setSplitObservationIds(ids => event.target.checked ? [...ids,item.id] : ids.filter(id => id !== item.id))}/>{item.observation_kind} · {formatDate(item.observed_at)} <small>{item.source_reference}</small></label>)}
                   <label>Etichetta nuova entità<input value={splitLabel} onChange={event => setSplitLabel(event.target.value)} maxLength={255} placeholder="Etichetta dell’entità separata"/></label>
                   <label>Motivazione<input value={splitReason} onChange={event => setSplitReason(event.target.value)} minLength={8} maxLength={1000} placeholder="Motivo documentato della separazione"/></label>
                   <button className="pg-primary compact" type="button" disabled={graphAnalysisBusy} onClick={() => void splitSelectedEntity()}>Crea entità separata</button>
                 </>}
               </div>
               <p className="pg-disclaimer">I punteggi sono euristici, non probabilità. La prossimità temporale non dimostra causalità, identità o relazione. Ogni correlazione richiede verifica umana.</p>
             </section>
             <section className="pg-panel"><div className="pg-panel-head"><div><h2>Nuova relazione suggerita</h2><p>Le relazioni vengono create come suggerimenti e richiedono revisione umana.</p></div><GitBranch size={18}/></div><form className="pg-stack-form" onSubmit={createRelationship}><label>Entità sorgente<select required value={relationshipSource} onChange={event => setRelationshipSource(event.target.value)}><option value="">Seleziona</option>{entities.filter(item => item.resolution_status !== 'merged').map(item => <option key={item.id} value={item.id}>{item.display_label}</option>)}</select></label><label>Tipo relazione<input required maxLength={100} value={relationshipType} onChange={event => setRelationshipType(event.target.value)} /></label><label>Entità destinazione<select required value={relationshipTarget} onChange={event => setRelationshipTarget(event.target.value)}><option value="">Seleziona</option>{entities.filter(item => item.resolution_status !== 'merged' && item.id !== relationshipSource).map(item => <option key={item.id} value={item.id}>{item.display_label}</option>)}</select></label><label>Confidenza (0–1)<input required type="number" min="0" max="1" step="0.05" value={relationshipConfidence} onChange={event => setRelationshipConfidence(event.target.value)}/></label><label>Riferimento di provenienza<input required maxLength={512} value={relationshipProvenance} onChange={event => setRelationshipProvenance(event.target.value)} placeholder="ID reperto, fonte o riferimento verificabile"/></label><button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || entities.filter(item => item.resolution_status !== 'merged').length < 2}><Plus size={15}/> Salva suggerimento</button></form></section>
            </div>
            <section className="pg-panel"><div className="pg-panel-head"><div><h2>Ricerca identificativi</h2><p>Ricerca esatta, normalizzata e limitata all’indagine selezionata.</p></div><Search size={18}/></div>
              <form className="pg-stack-form" onSubmit={searchGraphIdentifiers}><label>Valore identificativo<input required maxLength={1024} value={identifierSearchValue} onChange={event => setIdentifierSearchValue(event.target.value)} placeholder="Username, email, dominio o altro identificativo"/></label><label>Tipo (facoltativo)<input maxLength={80} value={identifierSearchType} onChange={event => setIdentifierSearchType(event.target.value)} placeholder="es. username, email"/></label><button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !identifierSearchValue.trim()}><Search size={14}/> Cerca nell’indagine</button></form>
              {identifierSearchCount !== null && <p className="pg-muted">{identifierSearchCount} corrispondenze trovate.</p>}
              {identifierSearchResults.length > 0 && <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>TIPO</th><th>VALORE</th><th>ENTITÀ</th><th>PROVENIENZA</th></tr></thead><tbody>{identifierSearchResults.map(item => <tr key={item.identifier_id}><td>{item.identifier_type}</td><td>{item.value}</td><td><button className="pg-link-button" onClick={() => {setSelectedGraphEntityId(item.entity.id);void loadEntityDetail(item.entity.id);void loadResolutionHistory(item.entity.id)}}>{item.entity.display_label}</button></td><td>{item.provenance_reference}</td></tr>)}</tbody></table></div>}
            </section>
            <section className="pg-panel"><div className="pg-panel-head"><div><h2>Entità</h2><p>Gli identificativi e gli attributi sono collegati alla loro provenienza.</p></div><span className="pg-status">{entities.length} record</span></div>
              {entities.length === 0 ? <div className="pg-empty"><Users size={24}/><b>Nessuna entità</b><p>Aggiungi la prima entità all’indagine.</p></div> : <div className="pg-entity-grid">{entities.map(item => <div className="pg-entity" key={item.id}><span>{item.entity_type}</span><b>{item.display_label}</b><small>{item.resolution_status}</small></div>)}</div>}
            </section>
            <section className="pg-panel"><div className="pg-panel-head"><div><h2>Cronologia attività</h2><p>Eventi append-only dell’indagine, con riferimenti hash per il controllo d’integrità.</p></div><div className="pg-row-actions"><span className="pg-status">{auditEventTotal} eventi</span><button className="pg-secondary" onClick={() => void loadInvestigationAuditEvents(0)}><RefreshCw size={14}/> Carica cronologia</button><button className="pg-secondary" disabled={!selectedInvestigationId || auditIntegrityBusy} onClick={() => void verifyInvestigationAuditIntegrity()}><ShieldCheck size={14}/> {auditIntegrityBusy ? 'Verifica…' : 'Verifica integrità'}</button></div></div>
              {auditIntegrity && <div className="pg-notice">
                <b>{auditIntegrity.is_valid === true ? 'Catena hash coerente' : auditIntegrity.is_valid === false ? 'Anomalie nella catena hash' : 'Risultato verifica server'}</b>
                <p>{String(auditIntegrity.verified_count ?? '—')} eventi verificati su {String(auditIntegrity.event_count ?? '—')} · Hash terminale: {String(auditIntegrity.terminal_hash ?? 'non disponibile')}</p>
                {Array.isArray(auditIntegrity.findings) && auditIntegrity.findings.length > 0 && <ul>{(auditIntegrity.findings as Array<{code?:string;event_id?:string|null;description?:string}>).map((finding, index) => <li key={finding.event_id || finding.code || index}>{finding.code || 'Anomalia'} · {finding.description || 'Dettaglio non disponibile'}{finding.event_id ? ` · Evento ${finding.event_id}` : ''}</li>)}</ul>}
                {Array.isArray(auditIntegrity.limitations) && <small>{(auditIntegrity.limitations as string[]).join(' ')}</small>}
              </div>}
              {auditEvents.length > 0 ? <><div className="pg-activity-list">{auditEvents.map(event => <article className="pg-activity-item" key={event.id}><div className="pg-activity-dot"/><div className="pg-activity-content"><div className="pg-activity-head"><b>{event.action}</b><span>{formatDate(event.occurred_at)}</span></div><p>{event.actor_type} · {event.actor_reference} · {event.result}</p><small>{JSON.stringify(event.details)}</small><code>SHA-256 {event.event_hash}</code></div></article>)}</div><div className="pg-row-actions"><button className="pg-secondary" disabled={auditEventOffset <= 0} onClick={() => void loadInvestigationAuditEvents(Math.max(0, auditEventOffset - 100))}>Eventi precedenti</button><span className="pg-small">Mostrati {auditEventOffset + 1}–{Math.min(auditEventOffset + auditEvents.length, auditEventTotal)} di {auditEventTotal}</span><button className="pg-secondary" disabled={auditEventOffset + auditEvents.length >= auditEventTotal} onClick={() => void loadInvestigationAuditEvents(auditEventOffset + 100)}>Eventi successivi</button></div></> : <div className="pg-empty"><Activity size={22}/><b>Cronologia non caricata</b><p>Carica gli eventi per visualizzare le attività registrate nell’indagine.</p></div>}
            </section>
            <section className="pg-panel"><div className="pg-panel-head"><div><h2>Relazioni</h2><p>Una relazione è verificata solo dopo una revisione autorizzata.</p></div><span className="pg-status">{relationships.length} record</span></div>
              <label className="pg-review-note">Nota per la prossima revisione<textarea rows={2} maxLength={1000} value={relationshipReviewNote} onChange={event => setRelationshipReviewNote(event.target.value)} placeholder="Motivazione della verifica, contestazione o decisione"/></label>
              {relationships.length === 0 ? <div className="pg-empty"><GitBranch size={24}/><b>Nessuna relazione</b><p>Le correlazioni automatiche non vengono promosse a fatti automaticamente.</p></div> : <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>RELAZIONE</th><th>CONFIDENZA</th><th>STATO</th><th>REVISIONE</th></tr></thead><tbody>{relationships.map(item => <tr key={item.id}><td><b>{entities.find(e => e.id === item.source_entity_id)?.display_label || 'Entità'} → {entities.find(e => e.id === item.target_entity_id)?.display_label || 'Entità'}</b><small>{item.relationship_type}</small></td><td>{Math.round(item.confidence * 100)}%</td><td><span className="pg-status">{item.verification_status}</span></td><td>{item.verification_status === 'suggested' ? <div className="pg-row-actions"><button className="pg-secondary" title="Verifica" onClick={() => void reviewRelationship(item.id, 'verified')}><CheckCircle2 size={14}/></button><button className="pg-secondary" title="Contesta" onClick={() => void reviewRelationship(item.id, 'disputed')}><AlertTriangle size={14}/></button><button className="pg-secondary" title="Respingi" onClick={() => void reviewRelationship(item.id, 'rejected')}><X size={14}/></button></div> : '—'}</td></tr>)}</tbody></table></div>}
            </section>
          </>}
          {view === 'Modules & Jobs' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">MODULE REGISTRY / JOB ORCHESTRATION</div><h1>Modules & Jobs<span>.</span></h1><p>Moduli versionati, job idempotenti e worker registrati per installazione.</p></div><div className="pg-counter"><Workflow size={18}/><b>{jobs.length}</b><small>job nell’indagine</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Indagine
                <select value={selectedInvestigationId} onChange={event => setSelectedInvestigationId(event.target.value)}>
                  <option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>
              <button className="pg-secondary" onClick={() => { void refreshJobs(); void loadWorkers() }}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            <div className="pg-graph-grid">
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Catalogo moduli</h2><p>Moduli attivi e pubblicati per questa installazione.</p></div><Workflow size={18}/></div>
                {modules.length === 0 ? <div className="pg-empty"><Workflow size={24}/><b>Nessun modulo pubblicato</b><p>Dal backend esegui il seed del modulo dimostrativo fixture.text_metrics.</p><code>python -m app.seed_demo_module</code></div> :
                  <div className="pg-module-list">{modules.map(item => <div className="pg-module" key={item.version_id}><div><b>{item.display_name}</b><small>{item.module_key} · v{item.version} · {item.category}</small><p>{item.description}</p></div><span className="pg-status">{item.version_status}</span></div>)}</div>}
              </section>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Esegui modulo dimostrativo</h2><p>Input locale di test; nessuna interrogazione esterna.</p></div><Cpu size={18}/></div>
                <form className="pg-stack-form" onSubmit={createDemoJob}>
                  <label>Modulo
                    <select value={selectedModuleKey} onChange={event => setSelectedModuleKey(event.target.value)} required>
                      {modules.map(item => <option key={item.version_id} value={item.module_key}>{item.module_key} · {item.version}</option>)}
                    </select>
                  </label>
                  <label>Testo sintetico da elaborare
                    <textarea rows={5} maxLength={50000} value={moduleText} onChange={event => setModuleText(event.target.value)} placeholder="Inserisci qui un testo di test non sensibile…"/>
                  </label>
                  <button className="pg-primary compact" type="submit" disabled={busy || !selectedInvestigationId || !modules.length || !moduleText.trim()}><Plus size={15}/> Crea job</button>
                </form>
              </section>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Job dell’indagine</h2><p>Lo stato viene aggiornato dal control plane e dai worker.</p></div><button className="pg-secondary" onClick={() => void refreshJobs()}><RefreshCw size={14}/> Aggiorna job</button></div>
              <div className="pg-stack-form">
                <label>Reperto da collegare agli indicatori promossi (facoltativo)
                  <select value={promotionEvidenceId} onChange={event => setPromotionEvidenceId(event.target.value)}>
                    <option value="">Nessun collegamento a un reperto</option>
                    {evidence.map(item => <option key={item.id} value={item.id}>{item.filename || item.title} · {item.id.slice(0, 8)}</option>)}
                  </select>
                </label>
                <p className="pg-small">Se selezioni un reperto, MOSAIC crea anche un'osservazione forense di tipo suggerimento. Il server verifica che il reperto appartenga all'indagine e che tu disponga del permesso di lettura.</p>
              </div>
              {jobs.length === 0 ? <div className="pg-empty"><Workflow size={24}/><b>Nessun job</b><p>Seleziona un modulo e crea una richiesta di elaborazione locale.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>JOB</th><th>STATO</th><th>TENTATIVI</th><th>CREATO</th><th>RISULTATO</th><th>AZIONI</th></tr></thead><tbody>
                  {jobs.map(item => <tr key={item.id}><td><b>{item.id.slice(0, 12)}</b><small>{item.investigation_id.slice(0, 12)}</small></td><td><span className="pg-status">{item.status}</span></td><td>{item.attempt_count}</td><td>{formatDate(item.created_at)}</td><td>{item.latest_attempt?.output_hash ? <code>{item.latest_attempt.output_hash.slice(0, 16)}…</code> : item.latest_attempt?.error_code || '—'}</td><td><div className="pg-row-actions"><button title="Dettaglio e risultato" onClick={() => void inspectJob(item.id)}><Search size={15}/></button>{['queued','assigned'].includes(item.status) && <button title="Annulla job" onClick={() => void cancelJob(item.id)}><X size={15}/></button>}{item.status === 'succeeded' && typeof item.latest_attempt?.output?.normalized_value === 'string' && <button title="Promuovi indicatore nel Knowledge Graph" onClick={() => void promoteIndicator(item)} disabled={busy}><Plus size={15}/></button>}</div></td></tr>)}
                </tbody></table></div>}
            </section>
            <div className="pg-graph-grid">
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Registra worker</h2><p>Richiede ruolo Owner/Admin e MFA verificata.</p></div><Cpu size={18}/></div>
                <form className="pg-stack-form" onSubmit={registerWorker}>
                  <label>Nome worker<input value={workerName} onChange={event => setWorkerName(event.target.value)} minLength={2} maxLength={160} required/></label>
                  <p className="pg-small">Versione 1.0 · Regione local · Capability python3 · Classificazione massima Interno · 512 MB</p>
                  <button className="pg-primary compact" type="submit" disabled={busy}><Plus size={15}/> Registra worker</button>
                </form>
                {workerToken && <div className="pg-worker-secret"><b>Credenziale mostrata una sola volta</b><small>Worker ID: {workerId}</small><textarea rows={3} readOnly value={workerToken}/><button className="pg-secondary" onClick={() => void copyWorkerToken()}><Copy size={14}/> Copia token</button></div>}
              </section>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Worker registrati</h2><p>Heartbeat e stato comunicati dal worker agent.</p></div><Users size={18}/></div>
                {workers.length === 0 ? <div className="pg-empty"><Cpu size={24}/><b>Nessun worker visibile</b><p>La gestione worker è riservata agli amministratori con MFA.</p></div> :
                  <div className="pg-worker-list">{workers.map(item => <div className="pg-module" key={item.id}><div><b>{item.name}</b><small>{item.version} · {item.region} · {item.capacity_memory_mb} MB</small><p>{item.last_heartbeat_at ? 'Heartbeat: ' + formatDate(item.last_heartbeat_at) : 'In attesa del primo heartbeat'}</p></div><span className="pg-status">{item.status}</span></div>)}</div>}
              </section>
            </div>
            <div className="pg-panel pg-worker-instructions">
              <div className="pg-panel-head"><div><h2>Avvio worker locale</h2><p>Installa le dipendenze backend e usa la credenziale worker tramite variabili d’ambiente.</p></div></div>
              <pre>{'cd backend\npython -m pip install -r requirements.txt\n# Imposta MOSAIC_WORKER_API_URL, MOSAIC_WORKER_INSTALLATION_ID e MOSAIC_WORKER_TOKEN\npython -m app.worker_agent'}</pre>
              <p className="pg-disclaimer">Il worker attuale esegue solo fixture.text_metrics con input locali e sintetici. Non avvia scansioni, scraping o connessioni a fonti esterne.</p>
            </div>
          </>}
          {view === 'Reports & Search' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">INVESTIGATION INTELLIGENCE / EXPORT</div><h1>Reports & Search<span>.</span></h1><p>Ricerca limitata alle risorse dell’indagine autorizzata ed export tracciati.</p></div><div className="pg-counter"><BookOpen size={18}/><b>{searchResults ? Object.values(searchResults.results).reduce((sum, items) => sum + items.length, 0) : 0}</b><small>risultati ricerca</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Indagine
                <select value={selectedInvestigationId} onChange={event => { setSelectedInvestigationId(event.target.value); setSearchResults(null); setInvestigationReport(null); setProvenanceSelectedEvidenceId('') }}>
                  <option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>
              <div className="pg-row-actions"><button className="pg-secondary" onClick={() => void exportReportJson()} disabled={!selectedInvestigationId}>JSON</button><button className="pg-secondary" onClick={() => void exportReport()} disabled={!selectedInvestigationId}><Download size={14}/> ZIP</button><button className="pg-secondary" onClick={() => void exportReportDocument('pdf')} disabled={!selectedInvestigationId}>PDF</button><button className="pg-secondary" onClick={() => void exportReportDocument('docx')} disabled={!selectedInvestigationId}>DOCX</button></div>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Provenienza investigativa</h2><p>Esplora i collegamenti documentati nel report: reperti, file, trasformazioni, osservazioni ed entità.</p></div><GitBranch size={18}/></div>
              <div className="pg-toolbar">
                <button className="pg-primary compact" onClick={() => void loadInvestigationProvenance()} disabled={!selectedInvestigationId || provenanceBusy}>
                  <GitBranch size={14}/>{provenanceBusy ? 'Caricamento…' : 'Carica indice'}
                </button>
                {investigationReport && <span className="pg-status">{investigationReport.provenance_index.version} · {investigationReport.provenance_index.summary.node_count || 0} nodi · {investigationReport.provenance_index.summary.edge_count || 0} collegamenti</span>}
              </div>
              {investigationReport && <>
                <label className="pg-select-label">Reperto di partenza
                  <select value={provenanceSelectedEvidenceId} onChange={event => setProvenanceSelectedEvidenceId(event.target.value)}>
                    <option value="">Seleziona reperto</option>
                    {provenanceEvidenceNodes.map(node => <option key={node.id} value={node.id.replace(/^evidence:/, '')}>{node.title || node.id}</option>)}
                  </select>
                </label>
                {!provenanceSelectedEvidenceId ? <div className="pg-empty"><FileSearch size={22}/><b>Nessun reperto nell’indice</b><p>Il report non contiene nodi reperto da esplorare.</p></div> : <>
                  <div className="pg-integrity-stats">
                    <div><b>{selectedProvenanceNodes.length}</b><small>nodi nel percorso connesso</small></div>
                    <div><b>{selectedProvenanceEdges.length}</b><small>collegamenti</small></div>
                    <div><b>{selectedProvenanceNodes.filter(node => node.type === 'evidence_file').length}</b><small>file coinvolti</small></div>
                  </div>
                  <div className="pg-provenance-explorer">
                    <div className="pg-provenance-column">
                      <h3>Nodi collegati</h3>
                      {selectedProvenanceNodes.map(node => <article className="pg-module" key={node.id}>
                        <div><b>{node.display_label || node.title || node.filename || node.id}</b><small>{node.type} · {node.id}</small>
                          {node.sha256 && <p><code>SHA-256: {node.sha256}</code></p>}
                          {node.source_reference && <p>Fonte: {node.source_reference}</p>}
                          {node.resolution_status && <p>Risoluzione: {node.resolution_status}</p>}
                          {node.role && <p>Ruolo file: {node.role}</p>}
                          {node.observation_kind && <p>Tipo osservazione: {node.observation_kind}</p>}
                          {node.relationship_type && <p>Relazione: {node.relationship_type}</p>}
                          {node.verification_status && <p>Verifica: {node.verification_status}</p>}
                          {node.review_status && <p>Revisione correlazione: {node.review_status}</p>}
                          {node.method && <p>Metodo: {node.method}</p>}
                          {node.score !== undefined && <p>Punteggio euristico: {node.score}</p>}
                          {node.confidence !== undefined && <p>Confidenza: {(node.confidence * 100).toFixed(1)}%</p>}
                          {node.execution_attestation && <p>Attestazione: {node.execution_attestation}</p>}
                        </div>
                      </article>)}
                    </div>
                    <div className="pg-provenance-column">
                      <h3>Relazioni e trasformazioni</h3>
                      {selectedProvenanceEdges.length ? selectedProvenanceEdges.map((edge,index) => <article className="pg-module" key={edge.source + edge.relation + edge.target + index}>
                        <div><b>{edge.relation.split('_').join(' ')}</b><small>{edge.source} → {edge.target}</small>
                          {edge.tool && <p>Strumento: {edge.tool}{edge.tool_version ? ' · ' + edge.tool_version : ''}</p>}
                          {edge.configuration_sha256 && <p><code>Config SHA-256: {edge.configuration_sha256}</code></p>}
                          {edge.execution_attestation && <p>Attestazione: {edge.execution_attestation}</p>}
                        </div>
                      </article>) : <p className="pg-muted">Nessun collegamento registrato per questo reperto.</p>}
                    </div>
                  </div>
                </>}
              </>}
              {!investigationReport && <p className="pg-muted">Carica l’indice per visualizzare la rete di provenienza. L’accesso e i dati restituiti sono controllati dal backend.</p>}
              <p className="pg-disclaimer">La rete mostra solo collegamenti registrati: non deduce causalità né prova da sola autenticità o completezza dei dati.</p>
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Ricerca nell’indagine</h2><p>Il backend verifica permessi prima di restituire record e metadati.</p></div><Search size={18}/></div>
              <form className="pg-search-form" onSubmit={runInvestigationSearch}>
                <input value={searchText} onChange={event => setSearchText(event.target.value)} minLength={2} maxLength={200} placeholder="Cerca entità, reperti, relazioni o riferimenti…" required/>
                <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId}><Search size={14}/> Cerca</button>
              </form>
            </section>
            {searchResults && <div className="pg-search-results">
              <section className="pg-panel"><div className="pg-panel-head"><div><h2>Entità</h2><p>Risultati: {searchResults.results.entities.length}</p></div></div>
                {searchResults.results.entities.length ? searchResults.results.entities.map(item => <div className="pg-module" key={item.id}><div><b>{item.label}</b><small>{item.type} · {item.resolution_status}</small></div></div>) : <p className="pg-muted">Nessun risultato.</p>}
              </section>
              <section className="pg-panel"><div className="pg-panel-head"><div><h2>Reperti</h2><p>Risultati: {searchResults.results.evidence.length}</p></div></div>
                {searchResults.results.evidence.length ? searchResults.results.evidence.map(item => <div className="pg-module" key={item.id}><div><b>{item.title}</b><small>{item.status} · {item.classification_level}</small></div></div>) : <p className="pg-muted">Nessun risultato.</p>}
              </section>
              <section className="pg-panel"><div className="pg-panel-head"><div><h2>Relazioni</h2><p>Risultati: {searchResults.results.relationships.length}</p></div></div>
                {searchResults.results.relationships.length ? searchResults.results.relationships.map(item => <div className="pg-module" key={item.id}><div><b>{item.type}</b><small>{item.verification_status}</small></div></div>) : <p className="pg-muted">Nessun risultato.</p>}
              </section>
              <section className="pg-panel"><div className="pg-panel-head"><div><h2>Osservazioni</h2><p>Risultati: {searchResults.results.observations.length}</p></div></div>
                {searchResults.results.observations.length ? searchResults.results.observations.map(item => <div className="pg-module" key={item.id}><div><b>{item.source_reference}</b><small>{item.observation_kind} · {formatDate(item.observed_at)}</small></div></div>) : <p className="pg-muted">Nessun risultato.</p>}
              </section>
            </div>}
            <section className="pg-panel pg-worker-instructions">
              <div className="pg-panel-head"><div><h2>Formato del report</h2><p>Il pacchetto contiene report.json e manifest.json.</p></div><ShieldCheck size={18}/></div>
              <p className="pg-disclaimer">L'export mantiene la classificazione dell'indagine, include hash e provenienza disponibile e non declassifica i dati. In questa versione non incorpora i byte originali dei file. La disponibilità dipende dai permessi report.export.</p>
            </section>
          </>}
          {view === 'Collaboration' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">ACCESS GOVERNANCE / COLLABORATION</div><h1>Collaboration<span>.</span></h1><p>Partecipanti espliciti, inviti monouso, scadenze e trasferimento ownership.</p></div><div className="pg-counter"><Users size={18}/><b>{participants.length}</b><small>partecipanti</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Indagine
                <select value={selectedInvestigationId} onChange={event => setSelectedInvestigationId(event.target.value)}>
                  <option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>
              <button className="pg-secondary" onClick={() => void loadCollaboration(selectedInvestigationId)}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            <div className="pg-graph-grid">
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Accetta un invito</h2><p>Incolla il token monouso ricevuto dall’Owner/Admin.</p></div><KeyRound size={18}/></div>
                <form className="pg-stack-form" onSubmit={async event => {
                  event.preventDefault()
                  try {
                    const result = await api<{ status: string; investigation_id: string }>('/api/v1/invitations/accept', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ token: acceptInvitationToken })
                    })
                    setAcceptInvitationToken('')
                    await loadWorkspace()
                    setSelectedInvestigationId(result.investigation_id)
                    setNotice('Invito accettato. Ora sei partecipante dell’indagine.')
                  } catch (e) {
                    setError(e instanceof Error ? e.message : 'Accettazione invito non riuscita.')
                  }
                }}>
                  <label>Token invito<textarea rows={3} value={acceptInvitationToken} onChange={event => setAcceptInvitationToken(event.target.value)} placeholder="Incolla qui il token ricevuto…" required/></label>
                  <button className="pg-primary compact" type="submit" disabled={!acceptInvitationToken.trim()}><CheckCircle2 size={15}/> Accetta invito</button>
                </form>
              </section>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Invita un partecipante</h2><p>Disponibile a Owner/Admin con MFA. Il destinatario deve già appartenere all’organizzazione.</p></div><Users size={18}/></div>
                {['owner','admin'].includes(selectedInvestigation?.role || '') ? <form className="pg-stack-form" onSubmit={createInvitation}>
                  <label>Email verificata dell’utente<input type="email" value={invitationEmail} onChange={event => setInvitationEmail(event.target.value)} placeholder="analista@azienda.it" required/></label>
                  <label>Ruolo nell’indagine<select value={invitationRole} onChange={event => setInvitationRole(event.target.value)}><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin" disabled={selectedInvestigation?.role !== 'owner'}>Admin (solo Owner)</option></select></label>
                  <label>Scadenza invito e accesso<input type="datetime-local" value={invitationExpiry} onChange={event => setInvitationExpiry(event.target.value)} required/></label>
                  <button className="pg-primary compact" type="submit"><Plus size={15}/> Genera invito</button>
                </form> : <div className="pg-empty"><ShieldCheck size={23}/><b>Permessi insufficienti</b><p>La gestione inviti richiede ruolo Owner/Admin e MFA.</p></div>}
                {invitationToken && <div className="pg-worker-secret"><b>Token generato · mostrato una sola volta</b><textarea rows={3} readOnly value={invitationToken}/><button className="pg-secondary" onClick={() => void copyInvitationToken()}><Copy size={14}/> Copia token</button><button className="pg-secondary" onClick={() => setInvitationToken('')}>Nascondi token</button></div>}
              </section>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Partecipanti</h2><p>Le autorizzazioni vengono applicate lato server a ogni richiesta.</p></div><span className="pg-status">{participants.length} record</span></div>
              {participants.length === 0 ? <div className="pg-empty"><Users size={24}/><b>Nessun partecipante</b><p>Seleziona un’indagine per visualizzare il suo perimetro di collaborazione.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>UTENTE</th><th>RUOLO</th><th>STATO</th><th>SCADENZA</th><th>AZIONI</th></tr></thead><tbody>
                  {participants.map(item => <tr key={item.user_id}><td><b>{item.display_name}</b><small>{item.user_id}</small></td><td>{item.role_code}</td><td><span className="pg-status">{item.status}</span></td><td>{item.expires_at ? formatDate(item.expires_at) : 'Nessuna'}</td><td><div className="pg-collab-actions">
                    {['owner','admin'].includes(selectedInvestigation?.role || '') && item.role_code !== 'owner' && item.status === 'active' && <>
                      <button className="pg-secondary" onClick={() => void changeParticipantStatus(item.user_id,'suspended')}>Sospendi</button>
                      <button className="pg-secondary" onClick={() => void changeParticipantStatus(item.user_id,'revoked')}>Revoca</button>
                    </>}
                    {['owner','admin'].includes(selectedInvestigation?.role || '') && item.status === 'suspended' && <button className="pg-secondary" onClick={() => void changeParticipantStatus(item.user_id,'active')}>Riattiva</button>}
                    {selectedInvestigation?.role === 'owner' && item.role_code !== 'owner' && item.status === 'active' && <button className="pg-secondary" onClick={() => void transferOwnership(item.user_id)}>Trasferisci proprietà</button>}
                  </div></td></tr>)}
                </tbody></table></div>}
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Inviti emessi</h2><p>I token non vengono conservati in chiaro e non possono essere recuperati dopo la creazione.</p></div><span className="pg-status">{invitations.length} record</span></div>
              {invitations.length === 0 ? <div className="pg-empty"><KeyRound size={24}/><b>Nessun invito consultabile</b><p>Solo Owner/Admin possono vedere gli inviti emessi.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>UTENTE</th><th>RUOLO</th><th>STATO</th><th>SCADENZA</th><th>AZIONE</th></tr></thead><tbody>
                  {invitations.map(item => <tr key={item.id}><td><b>{item.invited_user_id.slice(0,12)}</b><small>{item.id}</small></td><td>{item.role_code}</td><td><span className="pg-status">{item.status}</span></td><td>{formatDate(item.expires_at)}</td><td>{item.status === 'pending' ? <button className="pg-secondary" onClick={() => void revokeInvitation(item.id)}>Revoca invito</button> : '—'}</td></tr>)}
                </tbody></table></div>}
            </section>
            <p className="pg-disclaimer">La proprietà può essere trasferita soltanto dall’Owner a un partecipante attivo. Gli Admin possono gestire i partecipanti ma non trasferire o cancellare definitivamente l’indagine. La creazione dell’invito non invia automaticamente un’email: il token deve essere consegnato tramite un canale sicuro.</p>
          </>}
          {view === 'Classification' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">DATA GOVERNANCE / CLASSIFICATION</div><h1>Classification<span>.</span></h1><p>Le livelli di protezione possono aumentare automaticamente, ma non diminuire senza approvazione separata.</p></div><div className="pg-counter"><ShieldCheck size={18}/><b>{classification?.policy_version ? '1' : '0'}</b><small>policy deterministica</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Indagine
                <select value={selectedInvestigationId} onChange={event => setSelectedInvestigationId(event.target.value)}>
                  <option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>
              <button className="pg-secondary" onClick={() => void loadClassification(selectedInvestigationId)}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            {classification && <>
              <div className="pg-graph-grid">
                <section className="pg-panel">
                  <div className="pg-panel-head"><div><h2>Classificazione dell'indagine</h2><p>Il livello dell'indagine viene ereditato dai reperti e dai dati derivati.</p></div><ShieldCheck size={18}/></div>
                  <div className="pg-classification-level"><span>Livello attuale</span><b>{classification.investigation.classification_level}</b></div>
                  <form className="pg-stack-form" onSubmit={event => { event.preventDefault(); void raiseClassification('investigation', classification.investigation.id) }}>
                    <label>Innalza a<select value={classificationTarget} onChange={event => setClassificationTarget(event.target.value)}>
                      <option value="internal">Interno</option><option value="confidential">Riservato</option><option value="highly_confidential">Altamente riservato</option>
                    </select></label>
                    <button className="pg-primary compact" type="submit"><ShieldCheck size={15}/> Innalza classificazione</button>
                  </form>
                </section>
                <section className="pg-panel">
                  <div className="pg-panel-head"><div><h2>Classificazione reperti</h2><p>Un reperto non può essere meno protetto dell'indagine che lo contiene.</p></div><Archive size={18}/></div>
                  {classification.evidence.length === 0 ? <div className="pg-empty"><Archive size={23}/><b>Nessun reperto</b><p>Non ci sono reperti nell'indagine selezionata.</p></div> : <form className="pg-stack-form" onSubmit={event => { event.preventDefault(); void raiseClassification('evidence', classificationEvidenceId) }}>
                    <label>Reperto<select value={classificationEvidenceId} onChange={event => setClassificationEvidenceId(event.target.value)}>{classification.evidence.map(item => <option key={item.id} value={item.id}>{item.title} · {item.classification_level}</option>)}</select></label>
                    <label>Nuovo livello<select value={classificationTarget} onChange={event => setClassificationTarget(event.target.value)}><option value="internal">Interno</option><option value="confidential">Riservato</option><option value="highly_confidential">Altamente riservato</option></select></label>
                    <button className="pg-primary compact" type="submit" disabled={!classificationEvidenceId}><ShieldCheck size={15}/> Innalza reperto e indagine</button>
                  </form>}
                </section>
              </div>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Reperti e livelli effettivi</h2><p>Il valore mostrato include l'ereditarietà dall'indagine.</p></div><span className="pg-status">{classification.evidence.length} record</span></div>
                {classification.evidence.length === 0 ? <p className="pg-muted">Nessun reperto da classificare.</p> : <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>REPERTO</th><th>LIVELLO EFFETTIVO</th><th>ID RISORSA</th></tr></thead><tbody>{classification.evidence.map(item => <tr key={item.id}><td><b>{item.title}</b></td><td><span className="pg-status">{item.classification_level}</span></td><td><code>{item.id}</code></td></tr>)}</tbody></table></div>}
              </section>
              <div className="pg-graph-grid">
                <section className="pg-panel">
                  <div className="pg-panel-head"><div><h2>Richiedi declassificazione</h2><p>Richiesta motivata; non modifica subito il livello di protezione.</p></div><KeyRound size={18}/></div>
                  <form className="pg-stack-form" onSubmit={createDeclassificationRequest}>
                    <label>Risorsa<select value={declassificationResourceType} onChange={event => {
                      setDeclassificationResourceType(event.target.value)
                      setDeclassificationResourceId(event.target.value === 'investigation' ? classification.investigation.id : (classification.evidence[0]?.id || ''))
                    }}><option value="investigation">Intera indagine</option><option value="evidence">Singolo reperto</option></select></label>
                    {declassificationResourceType === 'evidence' && <label>Reperto<select value={declassificationResourceId} onChange={event => setDeclassificationResourceId(event.target.value)}>{classification.evidence.map(item => <option key={item.id} value={item.id}>{item.title} · {item.classification_level}</option>)}</select></label>}
                    <label>Livello richiesto<select value={declassificationTarget} onChange={event => setDeclassificationTarget(event.target.value)}><option value="public">Pubblico</option><option value="internal">Interno</option><option value="confidential">Riservato</option></select></label>
                    <label>Motivazione<textarea rows={3} minLength={10} maxLength={4000} value={declassificationReason} onChange={event => setDeclassificationReason(event.target.value)} placeholder="Spiega la base documentale e il motivo della richiesta…"/></label>
                    <button className="pg-primary compact" type="submit" disabled={!declassificationResourceId || declassificationReason.trim().length < 10}><Plus size={15}/> Invia richiesta</button>
                  </form>
                </section>
                <section className="pg-panel">
                  <div className="pg-panel-head"><div><h2>Valutazione indipendente</h2><p>Solo Owner/Admin con MFA possono approvare o respingere. Il richiedente non può auto-approvare.</p></div><ShieldCheck size={18}/></div>
                  <form className="pg-stack-form" onSubmit={event => event.preventDefault()}>
                    <label>Riferimento approvazione<input value={approvalReference} onChange={event => setApprovalReference(event.target.value)} placeholder="APPROVAL-..." maxLength={160}/></label>
                    <label>Motivazione decisione<textarea rows={3} value={decisionReason} onChange={event => setDecisionReason(event.target.value)} maxLength={2000} placeholder="Motiva approvazione o rifiuto…"/></label>
                  </form>
                </section>
              </div>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Richieste di declassificazione</h2><p>Le richieste approvate sono applicate solo dopo la verifica della separazione dei compiti.</p></div><span className="pg-status">{declassificationRequests.length} richieste</span></div>
                {declassificationRequests.length === 0 ? <div className="pg-empty"><KeyRound size={23}/><b>Nessuna richiesta</b><p>Non sono presenti richieste visibili per questa indagine.</p></div> : <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>RISORSA</th><th>DA → A</th><th>RICHIEDENTE</th><th>STATO</th><th>DECISIONE</th></tr></thead><tbody>{declassificationRequests.map(item => <tr key={item.request_id}><td><b>{item.resource_type}</b><small>{item.resource_id.slice(0,12)}</small></td><td>{item.current_level} → {item.requested_level}</td><td><code>{item.requester_id.slice(0,12)}</code></td><td><span className="pg-status">{item.status}</span></td><td>{item.status === 'pending' && ['owner','admin'].includes(selectedInvestigation?.role || '') && item.requester_id !== user.id ? <div className="pg-collab-actions"><button className="pg-secondary" disabled={!approvalReference.trim() || decisionReason.trim().length < 5} onClick={() => void decideDeclassification(item.request_id,'approve')}>Approva</button><button className="pg-secondary" disabled={!approvalReference.trim() || decisionReason.trim().length < 5} onClick={() => void decideDeclassification(item.request_id,'reject')}>Respingi</button></div> : item.approval_reference || '—'}</td></tr>)}</tbody></table></div>}
              </section>
            </>}
            <section className="pg-panel pg-worker-instructions">
              <div className="pg-panel-head"><div><h2>Regole applicate</h2><p>Motore deterministico · policy {classification?.policy_version || '—'}</p></div><ShieldCheck size={18}/></div>
              <ul className="pg-classification-rules">
                <li>Default Interno; in caso di incertezza si applica Riservato.</li>
                <li>Una fonte pubblica non rende automaticamente pubblico il dato.</li>
                <li>Innalzamenti consentiti; riduzioni solo tramite approvazione separata e motivata.</li>
                <li>Le proposte AI non possono concedere permessi o declassificare.</li>
                <li>Un reperto eredita la classificazione dell'indagine; un reperto più riservato innalza l'indagine.</li>
              </ul>
              <p className="pg-disclaimer">Questa è la prima implementazione alpha del flusso. Il motore è deterministico e non usa output AI per decidere livelli o autorizzazioni.</p>
            </section>
          </>}
          {view === 'Organization Security' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">ORGANIZATION / ABAC GOVERNANCE</div><h1>Organization Security<span>.</span></h1><p>Clearance per membership, least privilege e audit delle modifiche.</p></div><div className="pg-counter"><KeyRound size={18}/><b>{organizationMembers.length}</b><small>membri attivi visibili</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Organizzazione
                <select value={selectedOrganizationId} onChange={event => setSelectedOrganizationId(event.target.value)}>
                  <option value="">Seleziona</option>{organizations.map(item => <option key={item.id} value={item.id}>{item.name} · {item.role || 'membro'} · {item.clearance_level || 'internal'}</option>)}
                </select>
              </label>
              <button className="pg-secondary" onClick={() => void loadOrganizationMembers(selectedOrganizationId)}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Directory e clearance</h2><p>Consultazione limitata a Owner/Admin con MFA verificata.</p></div><ShieldCheck size={18}/></div>
              {organizationMembers.length === 0 ? <div className="pg-empty"><Users size={24}/><b>Nessun membro visibile</b><p>Se non hai il ruolo amministrativo o la MFA, il backend nega la consultazione.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>UTENTE</th><th>RUOLO</th><th>CLEARANCE</th><th>STATO</th><th>SCADENZA</th></tr></thead><tbody>
                  {organizationMembers.map(item => <tr key={item.user_id}><td><b>{item.user_id === user.id ? user.display_name + ' (tu)' : item.user_id.slice(0,12)}</b><small>{item.user_id}</small></td><td>{item.role_code}</td><td><span className="pg-status">{item.clearance_level}</span></td><td>{item.status}</td><td>{item.expires_at ? formatDate(item.expires_at) : 'Nessuna'}</td></tr>)}
                </tbody></table></div>}
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Concedi o riduci clearance</h2><p>Il richiedente non può modificare la propria clearance. Il livello assegnato non può superare quello del grantor.</p></div><KeyRound size={18}/></div>
              <form className="pg-stack-form" onSubmit={grantMembershipClearance}>
                <label>Membro
                  <select value={targetMemberUserId} onChange={event => setTargetMemberUserId(event.target.value)} required>
                    <option value="">Seleziona membro</option>
                    {organizationMembers.filter(item => item.user_id !== user.id && item.status === 'active').map(item => <option key={item.user_id} value={item.user_id}>{item.user_id.slice(0,12)} · {item.role_code} · {item.clearance_level}</option>)}
                  </select>
                </label>
                <label>Nuova clearance
                  <select value={targetClearance} onChange={event => setTargetClearance(event.target.value)}>
                    <option value="public">Pubblico</option><option value="internal">Interno</option><option value="confidential">Riservato</option><option value="highly_confidential">Altamente riservato</option>
                  </select>
                </label>
                <label>Motivazione audit
                  <textarea rows={3} minLength={8} maxLength={2000} value={clearanceReason} onChange={event => setClearanceReason(event.target.value)} placeholder="Motiva la concessione o la riduzione…"/>
                </label>
                <button className="pg-primary compact" type="submit" disabled={!selectedOrganizationId || !targetMemberUserId || clearanceReason.trim().length < 8}><ShieldCheck size={15}/> Aggiorna clearance</button>
              </form>
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Quote operative</h2><p>Limiti server-side per la coda e l'esecuzione dei job. Valori iniziali provvisori, non piani commerciali.</p></div><Activity size={18}/></div>
              {organizationQuota && <form className="pg-stack-form" onSubmit={saveOrganizationQuota}>
                <div className="pg-classification-level"><span>Origine configurazione</span><b>{organizationQuota.source==='defaults'?'Valori iniziali':'Override organizzazione'}</b></div>
                <label>Massimo job in coda<input type="number" min={1} max={100000} required value={organizationQuota.max_queued_jobs} onChange={event=>setOrganizationQuota({...organizationQuota,max_queued_jobs:Number(event.target.value)})}/></label>
                <label>Massimo job simultanei<input type="number" min={1} max={10000} required value={organizationQuota.max_concurrent_jobs} onChange={event=>setOrganizationQuota({...organizationQuota,max_concurrent_jobs:Number(event.target.value)})}/></label>
                <label>Massimo job creati al giorno (UTC)<input type="number" min={1} max={10000000} required value={organizationQuota.max_jobs_per_day} onChange={event=>setOrganizationQuota({...organizationQuota,max_jobs_per_day:Number(event.target.value)})}/></label>
                <label>Motivazione audit<textarea minLength={8} maxLength={2000} required value={quotaReason} onChange={event=>setQuotaReason(event.target.value)} placeholder="Motiva la modifica dei limiti…"/></label>
                <button className="pg-primary compact" type="submit" disabled={quotaReason.trim().length<8}>Salva quote</button>
              </form>}
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Ruolo, sospensione e scadenza membership</h2><p>Owner/Admin con MFA. Il ruolo Owner non è modificabile da questo endpoint.</p></div><Users size={18}/></div>
              <form className="pg-stack-form" onSubmit={updateOrganizationMembership}>
                <label>Membro<select required value={targetMemberUserId} onChange={event=>{const id=event.target.value;const item=organizationMembers.find(member=>member.user_id===id);setTargetMemberUserId(id);if(item){setMembershipRole(item.role_code==='owner'?'operator':item.role_code);setMembershipStatus(item.status);setMembershipExpiry(item.expires_at?new Date(item.expires_at).toISOString().slice(0,16):'')}}}><option value="">Seleziona membro</option>{organizationMembers.filter(item=>item.user_id!==user.id && item.status!=='invited').map(item=><option key={item.user_id} value={item.user_id}>{item.user_id.slice(0,12)} · {item.role_code} · {item.status}</option>)}</select></label>
                <label>Ruolo<select value={membershipRole} onChange={event=>setMembershipRole(event.target.value)}><option value="admin">Admin</option><option value="operator">Operator</option><option value="viewer">Viewer</option></select></label>
                <label>Stato<select value={membershipStatus} onChange={event=>setMembershipStatus(event.target.value)}><option value="active">Attiva</option><option value="suspended">Sospesa</option><option value="revoked">Revocata</option></select></label>
                <label>Scadenza membership (facoltativa)<input type="datetime-local" value={membershipExpiry} onChange={event=>setMembershipExpiry(event.target.value)}/></label>
                <label>Motivazione audit<textarea required minLength={8} maxLength={2000} value={membershipReason} onChange={event=>setMembershipReason(event.target.value)} placeholder="Motivazione della modifica…"/></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedOrganizationId || !targetMemberUserId || membershipReason.trim().length<8}>Aggiorna membership</button>
              </form>
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Invita un membro nell'organizzazione</h2><p>Alpha: l'utente deve avere già un account verificato nella stessa installazione. Il token è monouso.</p></div><Plus size={18}/></div>
              <form className="pg-stack-form" onSubmit={createOrganizationInvitation}>
                <label>Email verificata<input type="email" required value={organizationInviteEmail} onChange={event=>setOrganizationInviteEmail(event.target.value)} placeholder="utente@azienda.it"/></label>
                <label>Ruolo<select value={organizationInviteRole} onChange={event=>setOrganizationInviteRole(event.target.value)}><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin (solo Owner)</option></select></label>
                <label>Scadenza<input type="datetime-local" required value={organizationInviteExpiry} onChange={event=>setOrganizationInviteExpiry(event.target.value)}/></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedOrganizationId || !organizationInviteEmail.trim()}>Crea invito</button>
              </form>
              {organizationInvitations.length>0 && <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>UTENTE</th><th>RUOLO</th><th>STATO</th><th>SCADENZA</th><th></th></tr></thead><tbody>
                {organizationInvitations.map(item=><tr key={item.id}><td>{item.invited_user_id.slice(0,12)}</td><td>{item.role_code}</td><td>{item.status}</td><td>{formatDate(item.expires_at)}</td><td>{item.status==='pending'&&<button className="pg-secondary" onClick={()=>void revokeOrganizationInvitation(item.id)}>Revoca</button>}</td></tr>)}
              </tbody></table></div>}
            </section>
            <section className="pg-panel pg-worker-instructions">
              <div className="pg-panel-head"><div><h2>Regole di accesso</h2><p>RBAC + ABAC · deny-by-default · least privilege</p></div><ShieldCheck size={18}/></div>
              <ul className="pg-classification-rules">
                <li>Il ruolo definisce le azioni; la clearance definisce il massimo livello di classificazione leggibile.</li>
                <li>La clearance è associata alla membership nell'organizzazione, non è un privilegio globale dell'account.</li>
                <li>Owner/Admin devono usare MFA per amministrare clearance e membership.</li>
                <li>Non è possibile aumentare la propria clearance o concedere una clearance superiore a quella del grantor.</li>
                <li>Le modifiche sono registrate nel security audit append-only e valgono alle richieste successive.</li>
              </ul>
            </section>
          </>}
          {view === 'Teams & Units' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">ORGANIZATION / TEAM GOVERNANCE</div><h1>Teams & Units<span>.</span></h1><p>Struttura gerarchica, appartenenze e ruoli interni dell'organizzazione.</p></div><div className="pg-counter"><Users size={18}/><b>{teams.length}</b><small>team attivi</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Organizzazione
                <select value={selectedOrganizationId} onChange={event => setSelectedOrganizationId(event.target.value)}>
                  <option value="">Seleziona</option>{organizations.map(item => <option key={item.id} value={item.id}>{item.name} · {item.role || 'membro'}</option>)}
                </select>
              </label>
              <button className="pg-secondary" onClick={() => void loadTeams(selectedOrganizationId)}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            <div className="pg-search-results">
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Unità e team</h2><p>Le unità figlie restano nello stesso perimetro organizzativo.</p></div><Users size={18}/></div>
                {teams.length === 0 ? <div className="pg-empty"><Users size={24}/><b>Nessun team configurato</b><p>Crea il primo team per organizzare i membri.</p></div> :
                  <div className="pg-module-list">{teams.map(item => <button key={item.id} className="pg-module" onClick={() => setSelectedTeamId(item.id)} style={{textAlign:'left',width:'100%',borderColor:selectedTeamId===item.id?'#8776ed':undefined}}>
                    <div><b>{item.name}</b><small>{item.slug} · {item.parent_team_id ? 'Unità figlia' : 'Unità principale'}</small><p>{item.description || 'Nessuna descrizione'}</p></div><span className="pg-status">{selectedTeamId===item.id?'Selezionato':'Apri'}</span>
                  </button>)}</div>}
              </section>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Crea team</h2><p>Richiede ruolo Owner/Admin con MFA verificata.</p></div><Plus size={18}/></div>
                <form className="pg-stack-form" onSubmit={createTeam}>
                  <label>Nome<input required minLength={2} maxLength={160} value={teamName} onChange={event=>setTeamName(event.target.value)} placeholder="Es. Threat Intelligence"/></label>
                  <label>Descrizione<textarea maxLength={2000} value={teamDescription} onChange={event=>setTeamDescription(event.target.value)}/></label>
                  <label>Team padre<select value={teamParentId} onChange={event=>setTeamParentId(event.target.value)}><option value="">Nessuno (unità principale)</option>{teams.filter(item=>item.status==='active').map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
                  <button className="pg-primary compact" type="submit" disabled={!selectedOrganizationId || !teamName.trim()}><Plus size={15}/> Crea team</button>
                </form>
              </section>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Membri del team selezionato</h2><p>Si possono aggiungere solo membri già attivi nell'organizzazione.</p></div><Users size={18}/></div>
              <div className="pg-toolbar">
                <label className="pg-select-label">Team<select value={selectedTeamId} onChange={event=>setSelectedTeamId(event.target.value)}><option value="">Seleziona team</option>{teams.map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
              </div>
              {selectedTeamId && teams.find(item=>item.id===selectedTeamId)?.status==='active' && <div className="pg-checkpoint-actions"><button type="button" className="pg-secondary" onClick={()=>void archiveTeam()}>Archivia team selezionato</button></div>}
              <form className="pg-stack-form" onSubmit={addTeamMember}>
                <label>Membro organizzazione<select required value={teamMemberUserId} onChange={event=>setTeamMemberUserId(event.target.value)}><option value="">Seleziona membro attivo</option>{organizationMembers.filter(item=>item.status==='active').map(item=><option key={item.user_id} value={item.user_id}>{item.user_id.slice(0,12)} · {item.role_code}</option>)}</select></label>
                <label>Ruolo nel team<select value={teamMemberRole} onChange={event=>setTeamMemberRole(event.target.value)}><option value="member">Membro</option><option value="lead">Responsabile</option></select></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedTeamId || !teamMemberUserId.trim()}><Plus size={15}/> Aggiungi membro</button>
              </form>
              {teamMembers.length===0 ? <div className="pg-empty"><Users size={22}/><p>Nessun membro attivo nel team selezionato.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>UTENTE</th><th>RUOLO</th><th>SCADENZA</th><th>AZIONE</th></tr></thead><tbody>
                  {teamMembers.map(item=><tr key={item.user_id}><td><b>{item.user_id.slice(0,12)}</b><small>{item.user_id}</small></td><td>{item.role_code}</td><td>{item.expires_at?formatDate(item.expires_at):'Nessuna'}</td><td><button className="pg-secondary" onClick={()=>void revokeTeamMember(item.user_id)}>Revoca</button></td></tr>)}
                </tbody></table></div>}
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Accesso dei team alle indagini</h2><p>Un Owner/Admin dell’indagine può concedere a un team accesso esplicito, con ruolo e scadenza. I membri attivi del team ereditano il ruolo assegnato.</p></div><ShieldCheck size={18}/></div>
              <div className="pg-toolbar">
                <label className="pg-select-label">Indagine
                  <select value={selectedInvestigationId} onChange={event=>setSelectedInvestigationId(event.target.value)}>
                    <option value="">Seleziona un’indagine</option>
                    {investigations.filter(item=>item.organization_id===selectedOrganizationId && (item.role==='owner'||item.role==='admin')).map(item=><option key={item.id} value={item.id}>{item.title}</option>)}
                  </select>
                </label>
              </div>
              <form className="pg-stack-form" onSubmit={grantTeamInvestigationAccess}>
                <label>Team da condividere<select required value={grantTeamId} onChange={event=>setGrantTeamId(event.target.value)}><option value="">Seleziona team attivo</option>{teams.filter(item=>item.status==='active').map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
                <label>Ruolo nell’indagine<select value={grantTeamRole} onChange={event=>setGrantTeamRole(event.target.value)}><option value="viewer">Viewer – sola lettura</option><option value="operator">Operator – attività autorizzate</option></select></label>
                <label>Scadenza (facoltativa)<input type="datetime-local" value={grantTeamExpiry} onChange={event=>setGrantTeamExpiry(event.target.value)}/></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !grantTeamId}><Plus size={15}/> Concedi accesso al team</button>
              </form>
              {investigationTeamGrants.length===0 ? <div className="pg-empty"><Users size={22}/><p>Nessun team condiviso con questa indagine, oppure non hai i permessi di gestione.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>TEAM</th><th>RUOLO</th><th>STATO</th><th>SCADENZA</th><th>AZIONE</th></tr></thead><tbody>
                  {investigationTeamGrants.map(item=><tr key={item.team_id}><td><b>{item.team_name}</b></td><td>{item.role_code}</td><td>{item.status}</td><td>{item.expires_at?formatDate(item.expires_at):'Nessuna'}</td><td>{item.status==='active'&&<button className="pg-secondary" onClick={()=>void revokeTeamInvestigationAccess(item.team_id)}>Revoca</button>}</td></tr>)}
                </tbody></table></div>}
            </section>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Condivisione tra organizzazioni</h2><p>Condivisione esplicita con un’altra organizzazione della stessa installazione. Il grant non trasferisce la proprietà dell’indagine.</p></div><ShieldCheck size={18}/></div>
              <form className="pg-stack-form" onSubmit={grantInvestigationOrganization}>
                <label>Organizzazione destinataria<select required value={shareOrganizationId} onChange={event=>setShareOrganizationId(event.target.value)}><option value="">Seleziona organizzazione</option>{organizations.filter(item=>item.id!==investigations.find(inv=>inv.id===selectedInvestigationId)?.organization_id).map(item=><option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
                <label>Ruolo concesso<select value={shareOrganizationRole} onChange={event=>setShareOrganizationRole(event.target.value)}><option value="viewer">Viewer – sola lettura</option><option value="operator">Operator – attività autorizzate</option></select></label>
                <label>Scadenza (facoltativa)<input type="datetime-local" value={shareOrganizationExpiry} onChange={event=>setShareOrganizationExpiry(event.target.value)}/></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !shareOrganizationId}><Plus size={15}/> Condividi con organizzazione</button>
              </form>
              {investigationOrganizationShares.length===0 ? <div className="pg-empty"><Users size={22}/><p>Nessuna condivisione organizzativa attiva o registrata.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>ORGANIZZAZIONE</th><th>RUOLO</th><th>STATO</th><th>SCADENZA</th><th>AZIONE</th></tr></thead><tbody>
                  {investigationOrganizationShares.map(item=><tr key={item.organization_id}><td><b>{item.organization_name}</b></td><td>{item.role_code}</td><td>{item.status}</td><td>{item.expires_at?formatDate(item.expires_at):'Nessuna'}</td><td>{item.status==='active'&&<button className="pg-secondary" onClick={()=>void revokeInvestigationOrganization(item.organization_id)}>Revoca</button>}</td></tr>)}
                </tbody></table></div>}
              <p className="pg-disclaimer">Nella versione attuale la condivisione è limitata a organizzazioni della stessa installazione. Le membership e la clearance dell’organizzazione destinataria vengono verificate ad ogni accesso.</p>
            </section>
            <p className="pg-disclaimer">Le membership di team non sostituiscono le membership organizzative: la revoca dell'accesso all'organizzazione prevale sempre. I controlli di autorizzazione restano applicati dal backend.</p>
          </>}
          {view === 'Retention & Legal Hold' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">GOVERNANCE / DATA LIFECYCLE</div><h1>Retention & Legal Hold<span>.</span></h1><p>Politiche di conservazione, sospensione delle cancellazioni e registro delle scadenze.</p></div><button className="pg-secondary" onClick={() => void loadRetentionWorkspace()}><RefreshCw size={14}/> Aggiorna</button></section>
            <div className="pg-panel"><div className="pg-panel-head"><div><h2>Nuova politica di conservazione</h2><p>Impostazione a livello installazione. Periodi non definiti restano aperti, come previsto dalla specifica.</p></div><span className="pg-status">Owner/Admin + MFA</span></div>
              <form className="pg-upload-form" onSubmit={saveRetentionPolicy}>
                <label>Categoria<select value={retentionCategory} onChange={event=>setRetentionCategory(event.target.value)}><option value="evidence_original">Originali evidenze</option><option value="evidence_derivative">Derivati evidenze</option><option value="investigation_activity">Attività indagine</option><option value="audit_event">Eventi audit</option><option value="operational_log">Log operativi</option><option value="report_export">Esportazioni report</option><option value="temporary_file">File temporanei</option><option value="backup">Backup</option></select></label>
                <label>Giorni di conservazione <input type="number" min="1" max="36500" value={retentionDays} onChange={event=>setRetentionDays(event.target.value)} placeholder="Lascia vuoto per conservazione senza scadenza"/></label>
                <label>Motivazione <input value={retentionReason} onChange={event=>setRetentionReason(event.target.value)} minLength={8} maxLength={2000} required placeholder="Motivo della politica…"/></label>
                <button className="pg-primary compact" type="submit" disabled={!retentionReason.trim()}>Salva politica</button>
              </form>
              <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>CATEGORIA</th><th>SCOPE</th><th>PERIODO</th><th>STATO</th><th>MOTIVAZIONE</th></tr></thead><tbody>{retentionPolicies.map(row=><tr key={row.id}><td>{row.data_category}</td><td>{row.scope_type}</td><td>{row.retention_days===null?'Senza scadenza':`${row.retention_days} giorni`}</td><td>{row.enabled?'Attiva':'Disattiva'}</td><td>{row.reason}</td></tr>)}</tbody></table></div>
            </div>
            <div className="pg-panel"><div className="pg-panel-head"><div><h2>Legal hold</h2><p>Blocca la cancellazione dei dati collegati a un'indagine fino al rilascio esplicito.</p></div></div>
              <form className="pg-upload-form" onSubmit={createInvestigationLegalHold}>
                <label>Indagine<select value={selectedInvestigationId} onChange={event=>setSelectedInvestigationId(event.target.value)} required><option value="">Seleziona indagine</option>{investigations.map(item=><option key={item.id} value={item.id}>{item.title}</option>)}</select></label>
                <label>Motivazione <input value={holdReason} onChange={event=>setHoldReason(event.target.value)} minLength={8} maxLength={2000} required placeholder="Motivo del blocco legale…"/></label>
                <button className="pg-primary compact" type="submit" disabled={!selectedInvestigationId || !holdReason.trim()}>Attiva legal hold</button>
              </form>
              <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>SCOPE</th><th>ID</th><th>STATO</th><th>MOTIVAZIONE</th><th>AZIONE</th></tr></thead><tbody>{legalHolds.map(row=><tr key={row.id}><td>{row.scope_type}</td><td><code>{row.scope_id}</code></td><td>{row.status}</td><td>{row.reason}</td><td>{row.status==='active'&&<button className="pg-secondary compact" onClick={()=>void releaseLegalHold(row.id)}>Rilascia</button>}</td></tr>)}</tbody></table></div>
            </div>
            <div className="pg-panel"><div className="pg-panel-head"><div><h2>Registro cancellazioni</h2><p>Scadenze e blocchi registrati. Questo modulo non esegue cancellazioni fisiche.</p></div><span className="pg-status">{deletionEntries.length} voci</span></div>
              <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>TIPO</th><th>RISORSA</th><th>SCADENZA</th><th>STATO</th><th>MOTIVO</th></tr></thead><tbody>{deletionEntries.map(row=><tr key={row.id}><td>{row.target_type}</td><td><code>{row.target_id}</code></td><td>{formatDate(row.due_at)}</td><td>{row.status}</td><td>{row.reason}</td></tr>)}</tbody></table></div>
            </div>
          </>}
          {view === 'Operations DLQ' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">OPERATIONS / DELIVERY RELIABILITY</div><h1>Dead Letter Queue<span>.</span></h1><p>Eventi email che hanno esaurito i tentativi. Azioni riservate a Owner con MFA verificata.</p></div><div className="pg-counter"><AlertTriangle size={18}/><b>{deadLetters.length}</b><small>eventi irrisolti</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Riferimento operativo / ticket
                <input value={deadLetterResolutionReference} onChange={event=>setDeadLetterResolutionReference(event.target.value)} minLength={3} maxLength={160} placeholder="Es. INC-2026-0042"/>
              </label>
              <button className="pg-secondary" onClick={()=>void loadDeadLetters()} disabled={deadLettersBusy}><RefreshCw size={14}/> Aggiorna</button>
            </div>
            <section className="pg-panel">
              <div className="pg-panel-head"><div><h2>Eventi non risolti</h2><p>Il payload e i token non vengono mostrati. Il replay verifica hash, invito pendente e disponibilità della chiave storica.</p></div><AlertTriangle size={18}/></div>
              {deadLettersBusy && deadLetters.length===0 ? <div className="pg-empty">Caricamento coda…</div> :
                deadLetters.length===0 ? <div className="pg-empty"><CheckCircle2 size={24}/><b>Nessun evento in Dead Letter</b><p>Non risultano consegne email in attesa di intervento.</p></div> :
                <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>TIPO EVENTO</th><th>CODICE ERRORE</th><th>TENTATIVI</th><th>FALLITO IL</th><th>HASH PAYLOAD</th><th>AZIONI</th></tr></thead><tbody>
                  {deadLetters.map(item=><tr key={item.id}><td><b>{item.event_type}</b><small>{item.id.slice(0,12)}</small></td><td><span className="pg-status pg-status-bad">{item.error_code}</span></td><td>{item.attempt_count}</td><td>{formatDate(item.failed_at)}</td><td><code>{item.payload_hash ? item.payload_hash.slice(0,18) : '—'}…</code></td><td><div className="pg-collab-actions">{item.event_type === 'organization.invitation.email_requested' ? <button className="pg-primary compact" onClick={()=>void replayDeadLetter(item.id)} disabled={deadLettersBusy || deadLetterResolutionReference.trim().length<3}><RotateCcw size={14}/> Riaccoda</button> : <span className="pg-status">Nuovo link richiesto</span>}<button className="pg-secondary compact" onClick={()=>void resolveDeadLetter(item.id)} disabled={deadLettersBusy || deadLetterResolutionReference.trim().length<3}>Chiudi</button></div></td></tr>)}
                </tbody></table></div>}
            </section>
            <section className="pg-panel pg-worker-instructions"><div className="pg-panel-head"><div><h2>Comportamento del replay</h2><p>Non crea un nuovo invito e non cambia destinatario o ruolo.</p></div><ShieldCheck size={18}/></div><ul className="pg-classification-rules"><li>Il token deve essere ancora decifrabile con una chiave storica presente nel keyring.</li><li>La copia DLQ e l'evento Outbox devono avere payload e hash identici.</li><li>L'invito deve essere ancora pendente e non scaduto; altrimenti va creato un nuovo invito.</li><li>Ogni replay/chiusura viene registrato nel Security Audit con il riferimento operativo indicato.</li></ul></section>
          </>}
          {view === 'Audit Integrity' && <>
            <section className="pg-welcome"><div><div className="pg-eyebrow">FORENSIC CONTROLS / CHAIN VERIFICATION</div><h1>Audit Integrity<span>.</span></h1><p>Ricalcolo SHA-256 e verifica dei collegamenti delle catene append-only registrate.</p></div><div className="pg-counter"><ShieldCheck size={18}/><b>{auditReport ? (auditReport.is_valid ? 'OK' : 'CHECK') : '—'}</b><small>stato ultima verifica</small></div></section>
            <div className="pg-toolbar">
              <label className="pg-select-label">Ambito verifica
                <select value={auditType} onChange={event => { setAuditType(event.target.value); setAuditReport(null) }}>
                  <option value="investigation">Attività dell’indagine</option>
                  <option value="custody">Catena di custodia di un reperto</option>
                  <option value="security">Security audit installazione (solo Owner + MFA)</option>
                </select>
              </label>
              {auditType !== 'security' && <label className="pg-select-label">Indagine
                <select value={selectedInvestigationId} onChange={event => { setSelectedInvestigationId(event.target.value); setAuditReport(null) }}>
                  <option value="">Seleziona</option>{investigations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>}
              {auditType === 'custody' && <label className="pg-select-label">Reperto
                <select value={auditEvidenceId} onChange={event => { setAuditEvidenceId(event.target.value); setAuditReport(null) }}>
                  <option value="">Seleziona</option>{evidence.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
                </select>
              </label>}
              <button className="pg-primary compact" onClick={() => void verifyAuditIntegrity()} disabled={auditBusy || (auditType !== 'security' && !selectedInvestigationId) || (auditType === 'custody' && !auditEvidenceId)}>
                <ShieldCheck size={15}/>{auditBusy ? 'Verifica…' : 'Verifica catena'}
              </button>
            </div>
            {auditReport && <>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Risultato verifica</h2><p>{auditReport.chain_type} · {Object.entries(auditReport.scope).map(([key,value]) => key + ': ' + value).join(' · ')}</p></div><span className={auditReport.is_valid ? 'pg-status pg-status-good' : 'pg-status pg-status-bad'}>{auditReport.is_valid ? 'Catena coerente' : 'Anomalie rilevate'}</span></div>
                <div className="pg-integrity-stats">
                  <div><b>{auditReport.event_count}</b><small>eventi registrati</small></div>
                  <div><b>{auditReport.verified_count}</b><small>digest verificati</small></div>
                  <div><b>{auditReport.findings.length}</b><small>anomalie</small></div>
                </div>
                <div className="pg-integrity-hash"><span>Hash terminale</span><code>{auditReport.terminal_hash || 'Nessun evento presente'}</code></div>
                <div className="pg-integrity-hash"><span>Primo evento</span><code>{auditReport.first_event_id || '—'}</code></div>
                <div className="pg-integrity-hash"><span>Ultimo evento</span><code>{auditReport.last_event_id || '—'}</code></div>
              </section>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Anomalie</h2><p>Dettaglio delle verifiche non superate.</p></div></div>
                {auditReport.findings.length === 0 ? <div className="pg-empty"><CheckCircle2 size={24}/><b>Nessuna anomalia rilevata</b><p>I record presenti hanno digest e collegamenti coerenti.</p></div> :
                  <div className="pg-audit-findings">{auditReport.findings.map((item,index) => <div className="pg-module" key={item.code + index}><div><b>{item.code}</b><small>{item.event_id || 'Catena'} </small><p>{item.description}</p></div></div>)}</div>}
              </section>
              <section className="pg-panel pg-worker-instructions">
                <div className="pg-panel-head"><div><h2>Limiti della verifica</h2><p>Controllo interno della catena presente a database.</p></div><CircleHelp size={18}/></div>
                <ul className="pg-classification-rules">{auditReport.limitations.map((item,index) => <li key={index}>{item}</li>)}</ul>
              </section>
            </>}
            {!auditReport && <section className="pg-panel pg-worker-instructions">
              <div className="pg-panel-head"><div><h2>Cosa viene controllato</h2><p>La verifica è read-only e non modifica i registri.</p></div><ShieldCheck size={18}/></div>
              <ul className="pg-classification-rules">
                <li>Presenza di un solo evento genesis e collegamento tramite previous_hash.</li>
                <li>Ricalcolo SHA-256 del payload canonico per ogni evento.</li>
                <li>Rilevamento di fork, record disconnessi, cicli e digest discordanti.</li>
                <li>Controllo della catena attività indagine, custody o security audit secondo lo scope selezionato.</li>
              </ul>
            </section>}
            {auditType === 'security' && <>
              <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Checkpoint firmati</h2><p>Merkle root + firma Ed25519 · soglia: 5 minuti o 10.000 nuovi eventi.</p></div><ShieldCheck size={18}/></div>
                <div className="pg-checkpoint-actions">
                  <button className="pg-primary compact" onClick={() => void createAuditCheckpoint()} disabled={auditCheckpointBusy}>
                    <Plus size={14}/>{auditCheckpointBusy ? 'Operazione…' : 'Crea checkpoint'}
                  </button>
                  <button className="pg-secondary" onClick={() => void loadAuditCheckpoints()} disabled={auditCheckpointBusy}><RefreshCw size={14}/> Aggiorna</button>
                </div>
                {auditCheckpoints.length === 0 ? <div className="pg-empty"><ShieldCheck size={23}/><b>Nessun checkpoint</b><p>Il primo checkpoint può essere creato quando esistono eventi security audit e la chiave privata Ed25519 è configurata.</p></div> :
                  <div className="pg-table-wrap"><table className="pg-table"><thead><tr><th>SEQ</th><th>EVENTI</th><th>MERKLE ROOT</th><th>CREATO</th><th>STATO</th><th>AZIONE</th></tr></thead><tbody>
                    {auditCheckpoints.map(item => <tr key={item.id}><td><b>#{item.sequence_number}</b><small>{item.id.slice(0,12)}</small></td><td>{item.event_count}<small>{item.first_event_id.slice(0,8)} → {item.last_event_id.slice(0,8)}</small></td><td><code>{item.merkle_root.slice(0,18)}…</code></td><td>{formatDate(item.created_at)}</td><td><span className="pg-status">{item.status}</span></td><td><button className="pg-secondary" onClick={() => void verifyStoredCheckpoint(item.id)} disabled={auditCheckpointBusy}><ShieldCheck size={14}/> Verifica</button></td></tr>)}
                  </tbody></table></div>}
              </section>
              {auditCheckpointVerification && <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Verifica checkpoint #{auditCheckpointVerification.sequence_number}</h2><p>{auditCheckpointVerification.checkpoint_id}</p></div><span className={auditCheckpointVerification.is_valid ? 'pg-status pg-status-good' : 'pg-status pg-status-bad'}>{auditCheckpointVerification.is_valid ? 'Firma e copertura valide' : 'Verifica fallita'}</span></div>
                <div className="pg-checkpoint-grid">
                  <div><b>{auditCheckpointVerification.coverage_valid ? 'OK' : 'FAIL'}</b><small>Copertura eventi</small></div>
                  <div><b>{auditCheckpointVerification.previous_checkpoint_valid ? 'OK' : 'FAIL'}</b><small>Checkpoint precedente</small></div>
                  <div><b>{auditCheckpointVerification.merkle_root_valid ? 'OK' : 'FAIL'}</b><small>Merkle root</small></div>
                  <div><b>{auditCheckpointVerification.checkpoint_hash_valid ? 'OK' : 'FAIL'}</b><small>Hash checkpoint</small></div>
                  <div><b>{auditCheckpointVerification.signature_valid ? 'OK' : 'FAIL'}</b><small>Firma Ed25519</small></div>
                </div>
                <div className="pg-integrity-hash"><span>Hash checkpoint</span><code>{auditCheckpointVerification.checkpoint_hash}</code></div>
                <div className="pg-integrity-hash"><span>Merkle root</span><code>{auditCheckpointVerification.computed_merkle_root || '—'}</code></div>
                <div className="pg-integrity-hash"><span>Firma</span><code>{auditCheckpointVerification.signature_base64url}</code></div>
                <p className="pg-disclaimer">Ancoraggio esterno: non ancorato. La firma è verificata con la chiave pubblica configurata, ma non esiste ancora una prova temporale indipendente.</p>
              </section>}
              {auditPublicKey && <section className="pg-panel">
                <div className="pg-panel-head"><div><h2>Chiave pubblica di verifica</h2><p>{auditPublicKey.algorithm} · ID {auditPublicKey.key_id}</p></div><KeyRound size={18}/></div>
                <div className="pg-integrity-hash"><span>Public key</span><code>{auditPublicKey.public_key_base64url}</code></div>
                <p className="pg-disclaimer">Questa chiave può essere conservata e distribuita ai verificatori offline. La chiave privata di firma non viene mai restituita dall'API.</p>
              </section>}
            </>}
            <p className="pg-disclaimer">Una catena valida non prova la completezza degli eventi o la veridicità delle informazioni. L’ancoraggio indipendente TSA/RFC3161 resta da realizzare prima di un uso forense in produzione.</p>
          </>}
          <footer className="pg-footer">© 2026 MOSAIC by Cyber Aware <span>Alpha di sviluppo · non usare con dati sensibili o in produzione</span></footer>
        </div>
      </main>

      {modal && <div className="pg-overlay" onMouseDown={() => setModal(false)}><form className="pg-modal" onSubmit={createInvestigation} onMouseDown={event => event.stopPropagation()}>
        <div className="pg-modal-head"><div><span className="pg-eyebrow">WORKSPACE / INVESTIGATIONS</span><h2>Nuova indagine</h2></div><button type="button" className="pg-icon-btn" onClick={() => setModal(false)}><X size={17}/></button></div>
        <label>Organizzazione<select required value={newOrganization} onChange={event => setNewOrganization(event.target.value)}><option value="">Seleziona organizzazione</option>{organizations.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
        <label>Titolo<input required minLength={2} maxLength={180} value={newTitle} onChange={event => setNewTitle(event.target.value)} /></label>
        <label>Descrizione<textarea rows={3} maxLength={10000} value={newDescription} onChange={event => setNewDescription(event.target.value)} /></label>
        <label>Modalità di autonomia<select value={autonomy} onChange={event => setAutonomy(event.target.value)}><option value="manual">Manuale</option><option value="assisted">Assistita</option><option value="automatic">Automatica (soggetta a policy)</option></select></label>
        <div className="pg-modal-actions"><button type="button" className="pg-secondary" onClick={() => setModal(false)}>Annulla</button><button className="pg-primary compact" type="submit" disabled={busy || !organizations.length}><Plus size={15}/> Crea indagine</button></div>
      </form></div>}
    </div>
  )
}
