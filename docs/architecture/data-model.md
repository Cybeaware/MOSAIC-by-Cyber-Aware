# MOSAIC — Modello dati concettuale

**Stato:** modello concettuale F0; non è DDL approvato né migrazione eseguibile.  
Le tabelle fisiche, vincoli e indici dovranno essere consolidate nei successivi ADR e migration set.

## 1. Convenzioni approvate

- PostgreSQL come database strutturato.
- UUIDv7 come identificatore primario.
- Timestamp `TIMESTAMPTZ` in UTC.
- Nomi snake_case; tabelle al plurale; FK con suffisso `_id`.
- Identificatori mai riutilizzati.
- `created_at` / `updated_at` dove appropriato.
- `deleted_at` solo per entità per cui la cancellazione logica è appropriata.
- Versionamento esplicito; JSONB solo per dati flessibili con schema validato.
- Vincoli DB e validazione applicativa.
- Scope tenant e investigation mantenuto anche nelle relazioni.
- RLS sulle tabelle pertinenti, con ruoli DB non-owner e contesto tenant impostato in modo sicuro.

## 2. Schemi logici

| Schema | Aggregati concettuali principali |
|---|---|
| identity | users, user_emails, auth_identities, user_credentials, user_mfa_methods, user_sessions, user_recovery_events, external_identity_links |
| organizations | installations, organizations, organizational_units, teams, groups, memberships, roles, invitations, delegations, supervisors, organization_events |
| investigations | investigations, investigation_members, investigation_roles, investigation_access_grants, investigation_settings |
| osint | module_manifests, module_versions, source_catalog, collection_jobs, collection_runs, observations |
| evidence | evidences, acquisitions, evidence_files, evidence_derivatives, evidence_hashes, custody_events, annotations, validations |
| graph | entities, identifiers, attributes, relationships, entity_resolution_candidates, entity_merge_events |
| security | policies, policy_versions, authorization_decisions, machine_identities, worker_credentials |
| classification | classification_labels, classification_rules, classification_events, declassification_requests |
| audit | audit_events, audit_checkpoints, audit_anchors, integrity_verifications |
| reporting | reports, report_versions, export_jobs, export_manifests |
| commercial | plans, licenses, entitlements, usage_counters |
| operations | workers, worker_capabilities, worker_heartbeats, outbox_messages, inbox_messages, job_attempts, service_health_events |

Questo elenco è una mappa concettuale e non autorizza la creazione immediata di tutte le tabelle.

## 3. Relazioni e invarianti

### Identità e organizzazioni
- Un utente è una persona/identità unica nell'ambiente identità; le membership in organizzazioni sono separate.
- La stessa email non è sufficiente per collegare account esterni.
- Membership, inviti, deleghe e ruoli hanno scope, stato e possibile scadenza.
- La revoca deve essere effettiva lato server e propagata a sessioni e job rilevanti.

### Indagini
- Ogni indagine ha un solo proprietario primario.
- Owner, Admin, Operator e Viewer hanno capacità distinte.
- Solo Owner trasferisce ownership ed esegue cancellazione permanente.
- Scadenza accessi controllata lato server a ogni richiesta, non solo nella UI.
- Modalità Manual, Assisted e Automatic sono configurazioni esplicite per indagine.

### Evidenze
- Separare record logico dell'evidenza, acquisizione, file originale, copia normalizzata e derivati.
- Un'evidenza può avere più acquisizioni e versioni.
- Gli originali non vengono sovrascritti; ogni trasformazione crea un nuovo derivato.
- La deduplicazione fisica non elimina riferimenti logici separati e deve rispettare confini tenant/classificazione.
- Eventi di catena di custodia sono append-only; correzioni come nuovi eventi.
- Hash verifica integrità dei byte rispetto a un digest; non dimostra da solo autenticità o veridicità.

### Knowledge graph
- Entità, osservazioni, identificatori, attributi e relazioni sono concetti distinti.
- Relazioni tipizzate, direzionali, temporali e con provenienza/confidenza/stato verifica.
- Merge/split tracciati e reversibili; record originari conservati.
- Nessun merge permanente basato soltanto su similarità o punteggio AI.
- Collegamenti tra indagini espliciti e autorizzati.

### Classificazione e autorizzazione
- La classificazione originale si conserva su copie e derivati; i derivati ereditano normalmente il livello più restrittivo.
- Aumenti automatici ammessi secondo regole; diminuzioni non automatiche.
- AI non concede permessi e non declassifica.
- Ogni accesso a oggetti e relazioni è filtrato da PDP/PEP server-side.

## 4. Audit e messaggistica

- Audit sicurezza, log operativi e attività investigative sono tre flussi distinti.
- Non registrare password, token, segreti o chiavi.
- Distinguere accesso backend a risorsa da visualizzazione lato client.
- Outbox/Inbox transazionali, idempotenza, deduplica, retry e DLQ per processi asincroni.
- Eventi di audit e catena di custodia non devono essere riscritti silenziosamente.

## 5. Ordine di consolidamento

1. Identità e contesto tenant.
2. Installazioni, organizzazioni e membership.
3. Indagini, partecipanti e policy.
4. Classificazione e autorizzazione.
5. Evidenze, acquisizioni e custody events.
6. Worker, job, outbox/inbox e moduli.
7. Graph e entity resolution.
8. Audit archive e attestazioni.
9. Reporting, search, commercial e operations.

Prima di produrre migrazioni: definire vincoli composti, dependency order, RLS, ruoli DB, transaction boundaries, ownership transfer, append-only e test cross-tenant.
