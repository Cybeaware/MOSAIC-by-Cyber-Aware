# MOSAIC — Registro decisioni architetturali (ADR)

Questo registro distingue le decisioni già approvate nella specifica dalle proposte tecniche e dalle questioni ancora aperte. Una proposta non diventa approvata solo perché compare in un documento tecnico.

## Decisioni approvate dalla specifica

| ID | Decisione | Fonte | Stato |
|---|---|---|---|
| D-001 | Distribuzione SaaS, Enterprise Dedicated e Self-hosted con core e modello logico comuni | Sezione 2 | APPROVATO |
| D-002 | Control plane con worker centralizzati/dedicati/distribuiti; identità macchina, scope limitato, federazione esplicita | Sezione 3 | APPROVATO |
| D-003 | Storage ibrido configurabile; PostgreSQL strutturato, S3-compatible per oggetti, Redis non archivio definitivo; classificazione | Sezione 4 | APPROVATO |
| D-004 | Identità personale, metodi auth multipli, MFA obbligatoria admin, sessioni revocabili, SSO per org | Sezione 5 | APPROVATO |
| D-005 | RBAC+ABAC, gerarchia di scope, deny-by-default, PDP/PEP, least privilege e SoD | Sezione 6 | APPROVATO |
| P-01 | Database PostgreSQL con 12 schemi logici | Sezione 11/12 | APPROVATO |
| P-02 | Convenzioni DB: UUIDv7, UTC, snake_case, versioning, vincoli e validazione | Sezione 11/12 | APPROVATO |
| P-03 | Dominio identità funzionalmente approvato; dettagli fisici da consolidare | Sezione 12 | APPROVATO FUNZIONALE |
| P-04 | Dominio organizzazioni e membership approvato; precedente DDL non approvato né testato | Sezione 12 | APPROVATO FUNZIONALE |
| DB-01…DB-70 | Decisioni di disegno database elencate nella specifica | Sezione 12 | APPROVATO |

## Proposte tecniche da valutare

| ID | Proposta | Verifica necessaria |
|---|---|---|
| PROP-API-01 | REST JSON HTTPS, OpenAPI, API versionate | Definizione contratto, versioning e test compatibilità |
| PROP-BE-01 | FastAPI + Pydantic | Verifica requisiti, supporto, performance e sicurezza |
| PROP-MSG-01 | NATS o RabbitMQ per broker durevole | Benchmark, delivery semantics, operatività e DLQ |
| PROP-WIN-01 | .NET con WPF o WinUI 3 | Prototipo UX, distribuzione, accessibilità e supporto Windows |
| PROP-DEP-01 | Container e orchestrazione iniziale semplice | Profilo SaaS/Dedicated/Self-hosted e requisiti operativi |
| PROP-KMS-01 | Profili KMS/HSM e BYOK per modello di distribuzione | Prova tecnica, responsabilità chiavi e requisiti cliente |
| PROP-AI-01 | AI sostituibile per estrazione, correlazione e sintesi | Benchmark, privacy, prompt injection, supervisione umana |

## Questioni aperte

- Provider KMS/HSM e TSA; granularità delle chiavi; recovery e rotazione.
- RPO/RTO, SLO, retention numerica, regioni, hardware e quote.
- Broker, framework backend definitivo, UI Windows e catalogo moduli iniziale.
- Prezzi, piani, termini, licenze e assistenza.
- Verifica legale di nome, marchio e domini MOSAIC.

## Procedura per nuove decisioni

Ogni ADR deve contenere: ID, data, contesto, stato, opzioni considerate, decisione, motivazione, conseguenze, rischi, alternative scartate, prove richieste e requisiti coinvolti.

Una modifica a una decisione APPROVATA richiede prima una change request con motivazione, impatto, alternative e conseguenze. Non modificare retroattivamente lo stato senza approvazione esplicita.
