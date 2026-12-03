# MOSAIC — Architettura di riferimento

**Stato:** baseline architetturale F0 derivata dalla specifica v1.0.  
**Importante:** descrive il target e non afferma che i componenti siano già implementati.

## 1. Principi non negoziabili

- Un solo prodotto, core logico, modello dati, contratti API e sistema modulare per SaaS, Dedicated e Self-hosted.
- Le differenze di distribuzione sono configurazioni e profili, non fork del codice.
- PostgreSQL è la fonte autorevole dei dati strutturati; storage S3-compatibile per oggetti; Redis solo cache/temporanei.
- Nessun client Windows o worker accede direttamente al database.
- Ogni accesso è autenticato, autorizzato lato server, classificato e sottoposto ad audit secondo policy.
- Deny-by-default; un errore o un risultato indeterminato del PDP non equivale ad autorizzazione.
- Worker isolati, con identità macchina revocabile e privilegi minimi per singolo job.
- Originali probatori immutabili; trasformazioni e derivati sono nuovi oggetti con provenienza.
- L'AI supporta l'analista, ma non concede permessi né declassifica dati.
- Fonti e metodi OSINT devono essere consentiti e autorizzati; niente bypass, accesso non autorizzato, persistenza o esfiltrazione.

## 2. Vista logica

```text
[Windows Desktop / Web Client]
            |
       HTTPS / OIDC
            |
[API Gateway / FastAPI application]
            |
  +---------+----------+----------------+
  |                    |                |
[Identity &         [Policy Engine] [Classification
 Organizations]     PDP / PEP        Service]
  |                    |                |
  +--------------------+----------------+
                       |
              [Application Services]
                       |
   +---------+---------+---------+----------+
   |         |         |         |          |
[Cases]  [Evidence] [Graph] [Search] [Reports]
   |         |         |         |          |
   +---------+---------+---------+----------+
                       |
      +----------------+------------------+
      |                |                  |
[PostgreSQL]    [S3-compatible]      [Audit Archive]
 authoritative   object storage      append-only
      |
[Outbox / Inbox] ---> [Durable Broker] ---> [Orchestrator]
                                             |
                                      [Worker Registry]
                                             |
                               [Isolated, policy-bound workers]
```

La vista è concettuale: componenti, confini e contratti saranno raffinati con ADR e threat model. Non rappresenta deployment già eseguito.

## 3. Domini PostgreSQL

La specifica approva un database PostgreSQL organizzato nei seguenti 12 schemi logici:

1. `identity`
2. `organizations`
3. `investigations`
4. `osint`
5. `evidence`
6. `graph`
7. `security`
8. `classification`
9. `audit`
10. `reporting`
11. `commercial`
12. `operations`

Le relazioni devono mantenere i confini di installazione, organizzazione e indagine. La separazione in schemi non sostituisce autorizzazione e isolamento tenant.

## 4. Servizi e responsabilità

| Servizio | Responsabilità |
|---|---|
| Identity | account personali, credenziali, MFA, sessioni, provider esterni |
| Organizations | installazioni, organizzazioni, gerarchie, membership, inviti, deleghe |
| Authorization | PDP, policy RBAC+ABAC, decisioni allow/deny/indeterminate |
| Classification | etichette, livelli, regole deterministiche, propagazione |
| Investigations | indagini, proprietario, partecipanti, modalità operativa |
| Module Registry | manifest versionati, permessi, compatibilità, limiti e dipendenze |
| Worker Control Plane | registrazione, identità macchina, heartbeat, capability e revoca |
| Orchestrator | assegnazione job, retry controllati, timeout, idempotenza e riconciliazione |
| Evidence | originali, acquisizioni, metadati, derivati, hash, provenance |
| Graph | entità, osservazioni, identificatori, relazioni e risoluzione |
| Audit | eventi append-only, integrità, checkpoint e verifiche |
| Reporting | generazione ed esportazione autorizzata con manifest |
| Search | ricerca testuale/strutturata/semantica con enforcement dei permessi |
| Operations | configurazioni, health, monitoraggio, migrazioni e deployment |
| Commercial | piani, licenze e quote server-side; regole commerciali ancora proposte |

## 5. Distribuzione

### SaaS
Installazione gestita centralmente da Cyber Aware. Isolamento rigoroso tra tenant su database, relazioni, cache, code, indici, storage ed export.

### Enterprise Dedicated
Infrastruttura dedicata al cliente; responsabilità di gestione e chiavi da definire nel contratto e nella configurazione.

### Self-hosted
Installazione autonoma presso il cliente. La gestione di chiavi, backup, aggiornamenti e supporto deve essere esplicitata.

Le tre modalità condividono core, migrazioni, API e manifest dei moduli.

## 6. Worker distribuiti

- Il worker avvia una connessione outbound autenticata e mantiene heartbeat.
- Possiede identità macchina unica, credenziali revocabili e appartenenza a una sola installazione, salvo federazione esplicita.
- Il control plane assegna solo job compatibili con policy, classificazione, regione, capacità, versione e organizzazione.
- Ogni job ha un perimetro di dati e permessi minimo.
- Moduli isolati, preferibilmente in container, con rete limitata.
- Retry, deduplica, timeout, offline e riassegnazione devono essere idempotenti e auditabili.

## 7. Storage e dati

- PostgreSQL: dati strutturati e relazioni.
- S3-compatible: file originali, derivati e oggetti di grandi dimensioni.
- Redis: cache, temporanei e supporto operativo; mai archivio probatorio definitivo.
- SHA-256 o algoritmo approvato/versionato: integrità dei byte, non autenticità della fonte.
- Classificazione Public/Internal/Confidential/Highly Confidential con default Internal; incertezza -> Confidential; nessuna declassificazione automatica.

Dettagli di retention, chiavi, cifratura, backup, data residency e gestione copie sono parametri ancora da definire/verificare.

## 8. API e comunicazione

La proposta iniziale è REST JSON su HTTPS con API esterna versionata `/api/v1` e API interna `/internal/v1`, OpenAPI, validazione schema, UUID, timestamp UTC, errori coerenti, paginazione a cursore e idempotency key per operazioni critiche.

L'uso di FastAPI/Pydantic e la scelta NATS vs RabbitMQ sono proposte da confermare tramite benchmark/ADR. Redis non sarà assunto come unico broker durevole.

## 9. Client

Il frontend React attuale è un prototipo web. La specifica propone un client desktop Windows con autenticazione moderna, HTTPS API, token in archivio sicuro e aggiornamenti firmati. WPF vs WinUI 3 e versione .NET restano da valutare. Il client non applica da solo le regole di sicurezza: il backend è autoritativo.

## 10. Stato attuale vs target

Il repository attuale contiene FastAPI, SQLAlchemy, SQLite, filesystem locale e dashboard React. La gestione di indagini e reperti è parziale. Non sono presenti nel codice esaminato i domini di identità, policy, multi-tenancy, worker, graph, classificazione, audit forense e DR.

La migrazione deve essere incrementale: prima fondamenta dati e sicurezza, poi nuove funzioni. Non collegare dati del prototipo a un ambiente multiutente prima di aver definito e verificato migrazione, ownership e controlli di accesso.


## Immutabilità forense (implementazione alpha)

I record in `evidence.evidence_files` sono immutabili a livello PostgreSQL: la migrazione `0012_evidence_files_immutable` applica un trigger che rifiuta UPDATE/DELETE. Originali, copie normalizzate e derivati sono registrati come righe/versioni distinte con lineage. La catena di custodia è già append-only a livello database. Questa protezione non sostituisce storage WORM, object-lock, cifratura, KMS o backup immutabili, ancora da implementare e validare prima della produzione.
