# MOSAIC by Cyber Aware

**MOSAIC Intelligence Platform**  
*Turn information into intelligence.*

MOSAIC è una piattaforma modulare per organizzare indagini, acquisizioni autorizzate, evidenze, provenienza, knowledge graph, collaborazione e report. Il repository contiene una prima alpha PostgreSQL e il prototipo SQLite precedente, mantenuto temporaneamente per confronto e compatibilità.

> **Stato:** alpha di sviluppo, non production-ready. Usa solo dati sintetici o esplicitamente autorizzati. Non caricare dati personali, classificati o soggetti a restrizioni legali.

## Stato dell'implementazione

| Area | Stato corrente |
|---|---|
| PostgreSQL | 12 schemi, migrazioni Alembic fino a `0023`, RLS FORCE e test cross-tenant |
| Identità | Login email/password Argon2id, sessioni hashate/revocabili, MFA TOTP e bootstrap Owner |
| Autorizzazioni | RBAC + ABAC lato server, clearance per membership e controlli di classificazione |
| Indagini e collaborazione | Indagini, inviti monouso, team/unità, membership, grant team e condivisione esplicita cross-organizzazione nella stessa installazione |
| Evidenze | Upload, SHA-256, verifica, download streaming, provenienza, custody append-only e annotazioni immutabili; riconciliazione storage read-only con digest e dimensione |
| Knowledge graph | Entità, identificatori, attributi, osservazioni e relazioni con verifica |
| Moduli e worker | Manifest versionati, job idempotenti, priorità/deadline, quote, worker machine-token, retry/backoff, Outbox/Inbox e DLQ; broker esterno e dispatcher sempre attivo ancora mancanti |
| Ricerca e report | Ricerca per indagine, report JSON/ZIP e export PDF/DOCX alpha con hash e classificazione |
| Audit | Catene hash per security/activity/custody, verificatore e checkpoint Merkle firmati Ed25519 |
| Interfaccia | React workspace PostgreSQL con aree indagini, evidenze, graph, job, report, collaborazione, classificazione e audit |
| Storage/DR/integrazioni | Filesystem/S3 versionato, SSE, riconciliazione digest; retention/legal hold/deletion registry e manifest integrità backup manuale; purge fisico, backup automatici, restore/DR, Object Lock/WORM e KMS/HSM restano da realizzare |

Le decisioni **APPROVATO**, **PROPOSTA**, **APERTO** e **DA VERIFICARE** conservano il significato definito nella specifica tecnica: una proposta non diventa automaticamente un requisito approvato.

## Avvio locale con Docker Compose (Windows, macOS, Linux)

Prerequisiti: Docker Desktop oppure Docker Engine con Docker Compose v2.

### 1. Configura i segreti locali

Dalla root del repository:

```powershell
Copy-Item .env.compose.example .env
```

Apri `.env` e sostituisci i placeholder. Non committare mai questo file.

Per generare password e pepper casuali con Python:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Per generare la chiave AES-256 URL-safe Base64 richiesta da `MOSAIC_MFA_ENCRYPTION_KEY`:

```powershell
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))"
```

Per generare le chiavi Ed25519 dei checkpoint audit, crea un ambiente Python locale nel backend, installa le dipendenze e avvia il generatore:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.security.audit_keygen
```

Copia `MOSAIC_AUDIT_SIGNING_KEY` e `MOSAIC_AUDIT_VERIFY_KEY` stampate dal comando dentro il file `.env`. La chiave privata deve restare segreta; non inserirla nel repository, nei log o in ticket. Poi torna alla root:

```powershell
deactivate
cd ..
```

### 2. Costruisci e avvia database, migrazioni, API e interfaccia

```powershell
docker compose --profile setup build
docker compose up -d postgres migrate api web
```

Il servizio `migrate` applica le migrazioni PostgreSQL e crea il ruolo `mosaic_runtime` non-superuser e `NOBYPASSRLS`. L'API usa questo ruolo, non l'account amministrativo del database.

### 3. Crea la prima installazione e l'Owner

```powershell
docker compose --profile setup run --rm bootstrap
```

Il bootstrap è interattivo. Inserisci il nome installazione, organizzazione, nome Owner, email e password. Alla fine mostra una sola volta l'Installation ID e il seed TOTP. Registra subito il seed in un'app authenticator e conserva l'Installation ID: servirà nella schermata di login.

Il bootstrap deve essere eseguito una sola volta su un database vuoto. Non ricreare il volume PostgreSQL per “resettare” un'installazione con dati da conservare.

### 4. Apri MOSAIC

- Interfaccia: http://localhost:5173
- API e OpenAPI: http://localhost:8000/docs
- Health API: http://localhost:8000/api/health

La schermata di login PostgreSQL richiede l'Installation ID stampato dal bootstrap, l'email, la password e il codice TOTP.

### 5. Riconciliazione storage (solo report, non cancella)

Imposta in `.env` `MOSAIC_AUDIT_INSTALLATION_ID` con l'UUID effettivo dell'installazione e, per S3, usa credenziali read-only separate con permesso di listing versioni.

```powershell
docker compose --profile operations run --rm storage-reconcile
```

Il report confronta i file registrati con oggetti/versioni del filesystem e S3; segnala mancanti, orfani e delete marker. Non modifica il database o lo storage. Il ruolo `mosaic_reconciler` ha solo SELECT sullo schema `evidence` e RLS; il ruolo API non ha permessi di cancellazione S3.

### 6. Arresto

```powershell
docker compose down
```

I volumi del database e delle evidenze restano conservati. **`docker compose down -v` elimina i volumi** e quindi cancella i dati locali: usalo solo quando la cancellazione è intenzionale.

## Avvio manuale (senza Docker)

Per l'API PostgreSQL servono PostgreSQL 16, un ruolo amministrativo per le migrazioni/bootstrap e un ruolo runtime non-owner per l'API.

Da `backend`, configurare prima `MOSAIC_DATABASE_URL` con l'account amministrativo e i segreti richiesti; poi:

```powershell
alembic upgrade head
python -m app.bootstrap
```

Dopo aver eseguito `backend/sql/provision-runtime-role.sql` come amministratore e impostato `MOSAIC_DATABASE_URL` con il ruolo `mosaic_runtime`, avviare:

```powershell
uvicorn app.postgres_main:app --host 127.0.0.1 --port 8000 --reload
```

Per la UI web:

```powershell
cd frontend
Copy-Item .env.example .env.local
npm install
npm run dev
```

Impostare `VITE_MOSAIC_INSTALLATION_ID` in `frontend/.env.local` oppure inserire l'ID nella schermata di login. Vite usa normalmente la porta 5173 e passa alla 5174 se è già occupata.

## Prototipo SQLite precedente

Il vecchio entrypoint è mantenuto temporaneamente:

```powershell
cd backend
uvicorn app.main:app --reload
```

Questo comando avvia il prototipo SQLite e non rappresenta lo stack PostgreSQL target. Per la nuova alpha usare sempre `app.postgres_main:app`.

## Documentazione tecnica

- [Specifiche dettagliate, sezioni 1–26](docs/specification/README.md)
- [Inventario requisiti e stato](docs/requirements/requirements-inventory.md)
- [Architettura target](docs/architecture/architecture.md)
- [Modello dati](docs/architecture/data-model.md)
- [Threat model](docs/security/threat-model.md)
- [Decisioni architetturali (ADR)](docs/adr/README.md)
- [Roadmap F0–F7](docs/roadmap/milestones.md)
- [API PostgreSQL e modalità operative](backend/README-API.md)
- [Fondazione PostgreSQL](backend/README-POSTGRES.md)
- Reconciler autonomo opzionale per worker/job offline, eseguibile come daemon tenant-scoped tramite Docker Compose profilo `operations`.
- Scheduler autonomo opzionale dei checkpoint audit Ed25519/Merkle, con daemon tenant-scoped e servizio Compose nel profilo `operations`.
- [Runbook backup PostgreSQL e restore controllato](docs/operations/backup-restore.md) (include gate post-restore per deletion registry/legal hold)
- [Runbook gestione e rotazione chiavi crittografiche](docs/operations/key-management.md) (keyring MFA/Audit, diagnostica e gap KMS/HSM)

## Stato CI e repository

Le modifiche PostgreSQL e frontend sono organizzate in pull request draft concatenate per milestone. I test automatizzati eseguono migrazioni PostgreSQL, suite backend, prova del ruolo runtime/RLS e build frontend. Il successo della CI non equivale a certificazione, threat review indipendente o approvazione per la produzione.

## Limiti prima della produzione

Restano da realizzare o verificare, tra l'altro: Object Lock/WORM sul provider S3, integrazione KMS/HSM gestita, rotazione orchestrata/recovery delle chiavi, ancoraggio TSA/RFC3161 esterno, broker durevole e orchestrazione distribuita robusta, client Windows, export PDF/DOCX completi e multilingua, integrazioni OIDC/SAML/SCIM, AI controllata, purge fisico retention/deletion, backup automatici, restore end-to-end/DR e tutte le prove V-01…V-10 previste dalla specifica. È disponibile un runbook manuale per dump PostgreSQL, manifest SHA-256 e restore isolato, ma non è un servizio di backup automatizzato né una prova di ripristino.

Nessuna raccolta OSINT su fonti esterne deve essere attivata senza fonti e metodi autorizzati, licenze/condizioni d'uso verificate e relative policy approvate.

## Licenza

Non è stata concessa alcuna licenza open source. Tutti i diritti restano riservati al titolare del repository finché non viene aggiunta una licenza.
