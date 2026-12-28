# MOSAIC PostgreSQL API v1 — alpha controllata

La nuova API PostgreSQL è un entrypoint separato dal prototipo SQLite:
- Prototipo esistente: `uvicorn app.main:app --reload`
- API PostgreSQL: `uvicorn app.postgres_main:app --reload`

Il client desktop/web non deve connettersi direttamente al database. L'API usa PostgreSQL e imposta il contesto RLS `mosaic.installation_id` per transazione.

## Configurazione

Impostare tramite variabili d'ambiente o secret manager:
- `MOSAIC_DATABASE_URL`: connessione PostgreSQL
- `MOSAIC_AUTH_RATE_LIMIT_PEPPER`: segreto casuale di almeno 32 caratteri, per HMAC dei contatori anti brute-force
- `MOSAIC_MFA_ENCRYPTION_KEY`: chiave AES-256 URL-safe Base64 legacy (32 byte), mantenuta per leggere ciphertext MFA precedenti durante la migrazione;
- `MOSAIC_MFA_KEYRING`: opzionale oggetto JSON `{\"v1\":\"<base64url-32-byte>\",\"v2\":\"...\"}`; conserva le chiavi attive e storiche;
- `MOSAIC_MFA_ACTIVE_KEY_ID`: ID presente nel keyring usato per cifrare i nuovi segreti MFA. Le nuove cifrature includono magic/versione e key ID; le vecchie cifrature senza header continuano a usare `MOSAIC_MFA_ENCRYPTION_KEY`.
- `MOSAIC_SESSION_TTL_MINUTES`: durata sessione, configurabile fra 5 e 1440 minuti; il default 480 è una proposta iniziale, non un parametro contrattuale approvato

Mai committare file `.env` o valori reali.

## Primo avvio

1. Avviare PostgreSQL.
2. Eseguire `alembic upgrade head`.
3. Configurare il ruolo amministrativo di provisioning e i segreti richiesti.
4. Eseguire `python -m app.bootstrap` da `backend`. Il comando è consentito solo su database senza installazioni.
5. Conservare l'Installation ID. Configurare il seed TOTP mostrato una sola volta nell'app authenticator dell'Owner.
6. Avviare `uvicorn app.postgres_main:app --reload`.

Il bootstrap crea installazione, organizzazione, Owner, email verificata dall'operatore, password Argon2id e MFA TOTP cifrata AES-256-GCM. Il ruolo DB del provisioning deve essere amministrativo e non va usato dal servizio runtime.


## Storage delle evidenze: filesystem e S3-compatible

Ogni record `evidence.evidence_files` conserva `storage_backend`, `storage_key` e, per provider versionati, `storage_version_id`. Il provider viene registrato al momento dell'acquisizione: verifica e download riaprono la stessa versione e non dipendono dal backend predefinito corrente. Il record è immutabile a livello PostgreSQL.

### Filesystem (default sviluppo)

- `MOSAIC_EVIDENCE_STORAGE_BACKEND=filesystem`
- `MOSAIC_EVIDENCE_STORAGE_DIR`: root persistente dei file.
- `MOSAIC_EVIDENCE_STAGING_DIR`: directory temporanea locale per upload in streaming.

Il file viene scritto in staging, calcolato SHA-256 e spostato atomicamente nella directory definitiva. Il filesystem locale non è storage WORM e richiede backup/ACL/monitoraggio del volume da parte del deployment.

### S3-compatible

Configurare nel secret manager o nell'ambiente del servizio:
- `MOSAIC_EVIDENCE_STORAGE_BACKEND=s3`
- `MOSAIC_S3_BUCKET`
- `MOSAIC_S3_ENDPOINT_URL` (opzionale per AWS; per provider compatibili, URL endpoint)
- `MOSAIC_S3_REGION` (default applicativo `us-east-1`)
- `MOSAIC_S3_ADDRESSING_STYLE=path|virtual|auto` (default `path` quando è presente endpoint custom)
- `MOSAIC_S3_REQUIRE_VERSIONING=true` (default: richiesto; il bucket deve restituire `Status=Enabled`)
- `MOSAIC_S3_SSE=AES256` oppure `aws:kms`; per SSE-KMS indicare `MOSAIC_S3_KMS_KEY_ID`.

Boto3 usa la propria credential chain (preferire workload identity/ruolo del servizio; per test locali si possono usare `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` e `AWS_SESSION_TOKEN`). Non inserire chiavi reali nel repository o nei log. Gli endpoint S3 devono usare HTTPS fuori da `development` e `test`.

Upload invia i byte al provider dopo aver calcolato SHA-256 localmente; il provider riceve anche metadata `sha256` e l'opzione SSE configurata. Il `VersionId` restituito (fino a 1.024 byte secondo le specifiche S3) viene salvato nell'EvidenceFile immutabile. Verifica e download richiedono espressamente quella versione. Le letture sono in streaming e non caricano l'intero oggetto in memoria. Il valore `null` o assente viene rifiutato quando il versioning è richiesto.

### Identità e privilegi S3 separati

Usare due service identity distinte:
- **Runtime API** — solo `s3:GetBucketVersioning`, `s3:PutObject` e `s3:GetObjectVersion` sul bucket/prefix MOSAIC. Non concedere `s3:ListBucketVersions`, `s3:DeleteObject`, `s3:DeleteObjectVersion` o `s3:PutBucketVersioning`.
- **Reconciler** — `s3:GetBucketVersioning`, `s3:ListBucketVersions` e `s3:GetObjectVersion` sul solo bucket/prefix necessario. Non concedere `s3:PutObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion` o modifiche al bucket. Il reconciler legge i byte in streaming per ricalcolare i digest registrati; non scrive né elimina oggetti.

In Docker Compose le due credenziali sono configurate separatamente tramite `MOSAIC_S3_RUNTIME_*` e `MOSAIC_S3_RECONCILE_*`. In ambienti gestiti preferire IAM roles/workload identity distinti anziché chiavi statiche. Per SSE-KMS, assegnare alla service identity runtime i permessi KMS minimi per scrivere/leggere con la specifica key; il reconciler necessita anche dei permessi KMS strettamente necessari a decifrare in lettura gli oggetti per il ricalcolo digest, ma non deve avere permessi di scrittura o gestione della key. La policy finale dipende dal provider e deve essere verificata nel deployment.

Se il caricamento S3 riesce ma la transazione PostgreSQL fallisce, l'oggetto non viene cancellato dal servizio runtime: viene segnalato come possibile orfano dal report di riconciliazione amministrativa. Il report è read-only e non esegue cleanup automatico. La scelta evita di attribuire al ruolo API il potere di cancellare versioni di evidenze già acquisite.

**Limite importante:** versioning S3 e Server-Side Encryption non equivalgono a Object Lock/WORM. L'adapter non attiva né verifica una retention Object Lock, non configura una policy legale di conservazione e non sostituisce KMS/HSM gestito, backup immutabili o prove indipendenti. Prima dell'uso operativo bisogna configurare tali controlli nel provider e verificare le policy/permessi del bucket. Disabilitare `MOSAIC_S3_REQUIRE_VERSIONING` riduce la protezione del riferimento storico, è consentito solo in development/test e non è raccomandato per evidenze.

## Endpoint iniziali

- `POST /api/v1/auth/login` — email, password e OTP se MFA attiva/obbligatoria
- `GET /api/v1/auth/me` — profilo e appartenenze dell'utente autenticato
- `POST /api/v1/auth/logout` — revoca sessione corrente
- `POST /api/v1/auth/logout-all` — revoca tutte le sessioni attive
- `GET /api/v1/organizations` — organizzazioni dell'utente
- `GET /api/v1/investigations` — indagini a cui l'utente partecipa
- `POST /api/v1/investigations` — crea un'indagine nell'organizzazione autorizzata
- `GET /api/v1/investigations/{id}` e `PATCH /api/v1/investigations/{id}` — lettura e modifica autorizzate
- `POST /api/v1/investigations/{id}/close` — chiusura
- `POST /api/v1/investigations/{id}/evidence` — caricamento file originale e creazione acquisizione/custody event
- `GET /api/v1/investigations/{id}/evidence` — elenco evidenze autorizzato
- `POST /api/v1/evidence/{id}/verify` — ricalcolo hash e registrazione validazione
- `GET /api/v1/evidence/{id}/download` — download autorizzato dell'originale
- `GET /api/v1/investigations/{id}/graph` — vista graph limitata all'indagine
- `POST /api/v1/investigations/{id}/graph/entities` — crea entità da revisionare
- `POST /api/v1/investigations/{id}/graph/entities/{entity_id}/identifiers` e `.../attributes` — aggiunge identificativi/attributi con provenienza
- `POST /api/v1/investigations/{id}/graph/entities/{entity_id}/observations` — collega un'osservazione a evidenza della stessa indagine
- `POST /api/v1/investigations/{id}/graph/relationships` — crea una relazione in stato suggerito
- `POST /api/v1/investigations/{id}/graph/relationships/{relationship_id}/verify` — conferma manuale consentita al solo Owner

Ogni richiesta, incluso login, deve includere `X-MOSAIC-Installation-ID`. Gli endpoint protetti usano `Authorization: Bearer <token>`. Il token in chiaro viene restituito una sola volta; nel database è conservato soltanto SHA-256 del token.

## Limiti attuali

- Questa è una API alpha per ambiente di sviluppo controllato.
- Registrazione pubblica, verifica email automatizzata, inviti, recovery, passkey, OIDC, SAML e SCIM non sono ancora implementati.
- MFA TOTP è supportata per login. È disponibile un keyring applicativo AES-256-GCM con key ID, selezione della chiave attiva e lettura delle chiavi storiche; i ciphertext legacy restano leggibili tramite `MOSAIC_MFA_ENCRYPTION_KEY`. La migrazione dei record legacy richiede un processo esplicito, non viene eseguita automaticamente. Il keyring via environment/secret manager non equivale a KMS/HSM: gestione hardware, rotazione orchestrata, audit delle operazioni e recovery restano da integrare e verificare.
- Sono disponibili adapter filesystem (sviluppo) e S3-compatible con versioning e Server-Side Encryption; Object Lock/WORM, KMS/HSM gestito, retention e backup indipendente restano da configurare/implementare.
- Non usare dati investigativi reali né esporre questa API su Internet prima di threat review, test di sicurezza e hardening.


## Moduli, job e worker (alpha locale)

La prima pipeline implementata è deliberatamente limitata:
- il catalogo accetta manifest versionati con JSON Schema;
- l'alpha pubblica ed esegue soltanto fonti `local_fixture`, senza egress di rete;
- la chiave di idempotenza `Idempotency-Key` impedisce duplicazioni involontarie di job;
- il worker usa una credenziale macchina revocabile, diversa dall'account utente;
- il worker può prelevare job solo della propria installazione e con versione/capability/classificazione compatibili;
- output validati rispetto allo schema dichiarato, con hash e tentativi;
- retry limitati a tre tentativi; dopo il limite il job entra in `dead_letter`.

### Seed e worker dimostrativo

Dopo aver applicato le migrazioni e aver configurato `MOSAIC_DATABASE_URL` con un ruolo che può inserire nel catalogo globale `osint`, eseguire:

`python -m app.seed_demo_module`

Il modulo disponibile è `fixture.text_metrics@1.0.0`: conta caratteri, parole e righe e calcola SHA-256 di un testo fornito localmente. Non consulta fonti esterne e non esegue codice ricevuto dal server.

Un Owner/Admin con MFA registra un worker tramite `POST /api/v1/workers`; la risposta mostra il token una sola volta. Configurare il servizio worker con:
- `MOSAIC_WORKER_API_URL`: URL base dell'API;
- `MOSAIC_WORKER_INSTALLATION_ID`: UUID dell'installazione;
- `MOSAIC_WORKER_TOKEN`: token macchina in secret manager;
- opzionale `MOSAIC_WORKER_POLL_SECONDS`: intervallo di polling, 1–60 secondi.

Avviare da `backend` con `python -m app.worker_agent`. Il worker invia heartbeat, preleva un job, avvia l'esecuzione allowlist e invia output/error code. Non esegue script arbitrari, moduli scaricati o comandi di sistema.

### Endpoint aggiuntivi

- `GET /api/v1/modules` — catalogo moduli pubblicati
- `POST /api/v1/modules` — registra un manifest come draft (Owner/Admin + MFA)
- `POST /api/v1/modules/{key}/{version}/publish` — pubblica una versione consentita
- `POST /api/v1/modules/{key}/revoke` — revoca modulo e versioni
- `POST /api/v1/investigations/{id}/jobs` — crea job (richiede `Idempotency-Key`)
- `GET /api/v1/investigations/{id}/jobs` e `GET /api/v1/jobs/{id}` — monitoraggio e risultato
- `POST /api/v1/jobs/{id}/cancel` — annulla job in coda/assegnato
- `POST /api/v1/workers`, `GET /api/v1/workers`, `POST /api/v1/workers/{id}/revoke` — gestione worker
- API interne `/internal/v1/worker/*` — heartbeat, polling, avvio, completamento e fallimento autenticati con token macchina

## PostgreSQL runtime role e isolamento

Dopo le migrazioni, creare un ruolo `mosaic_runtime` non-owner, non-superuser e `NOBYPASSRLS` tramite `backend/sql/provision-runtime-role.sql`. Il servizio API non deve usare il ruolo amministrativo/migration. Il ruolo runtime riceve solo USAGE e SELECT/INSERT/UPDATE sugli schemi applicativi; niente DELETE o ownership. I trigger append-only proteggono inoltre gli eventi di audit e custody.

La CI provisiona il ruolo su PostgreSQL e verifica che due installazioni non possano leggere o modificare le righe dell'altra. L'assenza del contesto tenant produce zero righe/deny, mai accesso globale.

## Limiti aggiuntivi

- Il runner dimostrativo non sostituisce un orchestrator distribuito completo, broker durevole, sandbox container o isolamento di rete del worker.
- Non sono ancora implementate attestazione/signature dei pacchetti modulo, KMS/HSM, storage S3, egress allowlist reale, scheduler multi-regione o recupero lease dei job dopo crash.
- Prima di moduli che interrogano fonti esterne servono decisioni approvate su fonti, licenze, condizioni d'uso, rate limit, isolamento e threat review.


## Search e reporting

- `GET /api/v1/investigations/{id}/search?q=...` — ricerca testuale circoscritta a una singola indagine, con limite di 100 risultati per categoria.
- `GET /api/v1/investigations/{id}/report` — report JSON strutturato, disponibile agli utenti con `report.generate`.
- `POST /api/v1/investigations/{id}/report/export` — pacchetto ZIP con `report.json` e `manifest.json`, SHA-256 e classificazione; richiede `report.export`.

Il report contiene metadati di evidenze, hash file originali, entità, relazioni, osservazioni e attività investigativa. In questa versione non incorpora i byte originali, non riduce la classificazione e dichiara i limiti dell'evidenza. PDF/DOCX e pacchetti completi con allegati sono ancora da implementare.


## Collaborazione e gestione partecipanti

- `GET /api/v1/investigations/{id}/participants` — elenco partecipanti visibile ai membri autorizzati.
- `POST /api/v1/investigations/{id}/invitations` — crea invito per account esistente con email verificata e membership attiva nell'organizzazione; Owner/Admin con MFA.
- `POST /api/v1/invitations/accept` — accetta invito con token monouso come identità destinataria.
- `GET /api/v1/investigations/{id}/invitations` — elenco inviti per Owner/Admin.
- `POST /api/v1/investigations/{id}/invitations/{invitation_id}/revoke` — revoca invito pendente.
- `PATCH /api/v1/investigations/{id}/participants/{user_id}` — aggiornamento ruolo consentito, stato o scadenza. Owner non è modificabile con questo endpoint.
- `POST /api/v1/investigations/{id}/transfer-ownership` — trasferimento atomico dell'Owner a un partecipante attivo; solo Owner e MFA.

I token invito vengono mostrati una sola volta e non sono conservati in chiaro. In alpha non è previsto l'invio email automatico: l'operatore consegna il token tramite un canale sicuro. Il destinatario deve già esistere ed appartenere all'organizzazione dell'indagine. Durata/scadenza, promozione dell'ex Owner ad Admin e supporto cross-organizzazione restano PROPOSTA/APERTI: vedere [ADR-0007](../docs/adr/ADR-0007-investigation-invitations.md).


## Immutabilità dei file e catena di custodia

La migrazione `0012_evidence_files_immutable` installa un trigger PostgreSQL che blocca ogni `UPDATE` o `DELETE` su `evidence.evidence_files`. Questo vale per originali, copie normalizzate e derivati: una trasformazione deve creare una nuova riga/versione con `original_file_id` e lineage esplicito, non sovrascrivere il record precedente. La catena di custodia rimane append-only tramite trigger DB; gli hash servono a verificare l'integrità dei byte acquisiti, non l'autenticità della fonte.


## Verifica catene di audit e custody

- `GET /api/v1/audit/security/integrity` — verifica della hash-chain security a livello installazione; nella alpha è riservata all'Owner attivo con MFA.
- `GET /api/v1/investigations/{id}/audit/integrity` — verifica append-only delle attività di un'indagine; Owner/Admin con MFA.
- `GET /api/v1/investigations/{id}/evidence/{evidence_id}/custody/integrity` — verifica della catena di custodia di un reperto; richiede audit.read e clearance evidence.read.

Il verificatore ricostruisce i payload canonici dei formati attualmente scritti, ricalcola SHA-256, controlla il genesis, i collegamenti `previous_hash`, i fork e gli eventi disconnessi. Non modifica i registri. Una catena valida riguarda solo gli eventi attualmente presenti nel database e non prova completezza storica, verità o autenticità. I checkpoint firmati, Merkle root e ancoraggio TSA/RFC3161 esterno restano da realizzare.


## Checkpoint Merkle firmati

La migrazione `0006` ha predisposto `audit_checkpoints` e `audit_anchors`; l'alpha ora implementa checkpoint interni:
- Merkle root dei digest SHA-256 degli eventi security inclusi;
- collegamento al checkpoint precedente tramite `previous_checkpoint_hash`;
- hash canonico del checkpoint firmato Ed25519;
- verifica di copertura, continuità, Merkle root, digest checkpoint e firma.

### Chiavi

Generare una coppia su una macchina amministrativa sicura:

`python -m app.security.audit_keygen`

Conservare `MOSAIC_AUDIT_SIGNING_KEY` solo in un secret manager/KMS e distribuire `MOSAIC_AUDIT_VERIFY_KEY` ai verificatori. Non committare valori reali in `.env`. La rotazione/key-id e una trust store storica per chiavi precedenti restano da definire.

### Endpoint

- `GET /api/v1/audit/public-key` — chiave pubblica Ed25519 per verifica offline.
- `POST /api/v1/audit/checkpoints` — crea checkpoint; primo checkpoint manuale consentito se esistono eventi, quelli successivi sono dovuti dopo 5 minuti o 10.000 nuovi eventi.
- `GET /api/v1/audit/checkpoints` — lista degli ultimi 100 checkpoint.
- `GET /api/v1/audit/checkpoints/{checkpoint_id}/verify` — verifica della firma e della copertura.

Creazione e consultazione installation-wide richiedono Owner attivo con MFA. Il checkpoint viene registrato append-only. L'alpha non invia timestamp a una TSA, non scrive prove su un servizio esterno e restituisce `external_anchor_status=not_anchored`: non interpretare una firma interna come attestazione temporale indipendente.


### Scheduler autonomo checkpoint audit

Oltre al comando one-shot, è disponibile la modalità daemon:

```bash
MOSAIC_AUDIT_INSTALLATION_ID="<installation-uuid>" \
python -m app.security.audit_checkpoint_scheduler --loop --interval-seconds 60
```

L'intervallo ammesso è 10–3600 secondi (default 60). Ogni ciclo richiama il servizio che applica le soglie checkpoint (5 minuti o 10.000 nuovi eventi); se non è dovuto, non crea un checkpoint vuoto. Il processo gestisce SIGINT/SIGTERM e riprova dopo errori temporanei, senza scrivere dettagli potenzialmente sensibili nei log.

Con Docker Compose è disponibile il servizio opzionale `audit-checkpoint-scheduler` nel profilo `operations`:

```bash
docker compose --profile operations up -d audit-checkpoint-scheduler
docker compose logs -f audit-checkpoint-scheduler
```

Il container usa il ruolo `mosaic_runtime` non-owner/NOBYPASSRLS, una sola installation ID e la chiave di firma dal secret manager. Non usa il ruolo amministrativo delle migrazioni. Per più installazioni serve un servizio separato per ciascun ID. La disponibilità del daemon e la rotazione/gestione della chiave restano responsabilità del deployment.

### Pianificazione periodica checkpoint

Il comando one-shot `python -m app.security.audit_checkpoint_scheduler` controlla una singola installazione. Impostare:
- `MOSAIC_AUDIT_INSTALLATION_ID`: UUID dell'installazione da schedulare;
- `MOSAIC_DATABASE_URL`: connessione DB con ruolo runtime non-owner e `NOBYPASSRLS`;
- `MOSAIC_AUDIT_SIGNING_KEY` e `MOSAIC_AUDIT_VERIFY_KEY`: chiavi Ed25519 dal secret manager.

Pianificare il comando ogni minuto tramite cron, Task Scheduler o CronJob del deployment. Il comando crea un checkpoint solo quando la soglia è raggiunta: almeno 5 minuti dal precedente oppure 10.000 nuovi eventi. Per SaaS multi-tenant l'orchestratore deve pianificare un'esecuzione scoped per ogni installazione; il comando non enumera né accede a tenant diversi. La disponibilità del job pianificato deve essere monitorata dal deployment, non si presume attiva per il solo fatto che il comando esiste.


## Riconciliazione read-only degli oggetti evidenza

La procedura `python -m app.security.storage_reconciliation --installation-id UUID` confronta i riferimenti `EvidenceFile` di una singola installazione con le versioni visibili nello storage:
- `missing`: record DB senza oggetto/versione corrispondente;
- `orphaned`: oggetti/versioni senza record DB;
- `delete_markers`: delete marker S3 che richiedono revisione.

La procedura non modifica DB o storage, non cancella oggetti e non rimuove delete marker. Usa una connessione DB dedicata `mosaic_reconciler` (sola SELECT sullo schema `evidence`, `NOBYPASSRLS`) e il tenant context RLS. Il ruolo API `mosaic_runtime` non deve ricevere i permessi di listing S3.

### Avvio con Docker Compose

Impostare `MOSAIC_AUDIT_INSTALLATION_ID` nel file `.env` all'UUID effettivo dell'installazione e avviare:

`docker compose --profile operations run --rm storage-reconcile`

Il servizio usa il ruolo PostgreSQL `mosaic_reconciler` e monta il volume filesystem in sola lettura. Per S3 configurare credenziali/ruolo separati con permessi read-only `s3:ListBucketVersions` e `s3:GetBucketVersioning` sul bucket/prefix; non riutilizzare il ruolo API. La riconciliazione S3 è paginata e include anche i delete marker.

Il processo restituisce JSON e termina con codice 0 se non trova differenze, 2 quando è richiesta revisione e codice diverso da zero in caso di configurazione/errore. Gli orfani sono solo segnalati: eventuali interventi richiedono un processo amministrativo separato e approvato. Non è implementata alcuna cancellazione automatica.


## Outbox / Inbox transazionale (dispatcher broker non ancora selezionato)

La creazione di un job inserisce il record `operations.jobs`, l'attività investigativa e l'evento `operations.outbox_events` nella **stessa transazione PostgreSQL**. Se il commit non avviene, nessuno dei tre record viene confermato.

### Outbox

- `event_key` è univoca per installazione e identifica l'evento logico; un enqueue ripetuto con payload/aggregate/schema identici restituisce l'evento esistente. Riusare la chiave con un contenuto differente produce un conflitto.
- `schema_version` identifica la versione del contratto evento; `payload_hash` è SHA-256 del JSON canonico.
- `claim_outbox_batch` seleziona eventi pending o lease scadute con `FOR UPDATE SKIP LOCKED`, imposta dispatcher owner e un `lease_token` casuale.
- `mark_outbox_published` e `retry_outbox_event` richiedono il token del lease corrente: un ACK tardivo proveniente da un dispatcher precedente non può chiudere un lease riassegnato.
- I retry usano backoff esponenziale e dopo 12 tentativi il messaggio passa a `dead_letter`; una copia del payload/hash/error code viene registrata in `operations.dead_letter_events`.

### Inbox

`record_inbox_message` deduplica per installazione, consumer e `message_id`. La ripetizione dello stesso ID con lo stesso payload è ignorata; lo stesso ID con payload differente viene rifiutato. `mark_inbox_processed` è una transizione one-shot da received a processed/failed. Le receipt devono essere committate nella stessa transazione dell'effetto applicativo del consumer.

### Limiti operativi

Questa milestone consegna persistenza, deduplicazione, lease, retry e Dead Letter, non un trasporto broker. Non è ancora implementato un dispatcher che pubblichi verso NATS, RabbitMQ, SQS o altro provider, né una garanzia end-to-end di consegna. La scelta del broker resta APERTA e il job worker alpha continua a interrogare il database direttamente. La migrazione `0015_outbox_delivery_hardening` non ricrea le tabelle già introdotte da `0014`: aggiunge vincoli per event_key, schema_version, hash e lease identificabili, e riporta a pending i lease legacy che non avevano token/owner recuperabili. Un dispatcher futuro dovrà inviare fuori dalla transazione DB, attendere ACK del broker e solo dopo marcare pubblicato con il lease token.


### Reconciler autonomo per worker e job

Oltre all'esecuzione one-shot, il reconciler supporta una modalità daemon per una sola installazione:

```bash
python -m app.operations.worker_reconciler \
  --installation-id "<installation-uuid>" \
  --loop \
  --interval-seconds 30
```

L'intervallo ammesso è 5–300 secondi (default 30). Il processo gestisce SIGINT/SIGTERM, termina in modo controllato e riprova al ciclo successivo dopo un errore temporaneo, registrando solo la classe dell'errore. Ogni ciclo apre una transazione tenant-scoped e richiama la riconciliazione di worker/job; non enumera altre installazioni.

Con Docker Compose è disponibile il servizio opzionale `worker-reconciler` nel profilo `operations`:

```bash
docker compose --profile operations up -d worker-reconciler
docker compose logs -f worker-reconciler
```

Impostare `MOSAIC_AUDIT_INSTALLATION_ID` all'UUID effettivo e, facoltativamente, `MOSAIC_WORKER_RECONCILE_INTERVAL_SECONDS`. Il container usa il ruolo `mosaic_runtime` non-owner/NOBYPASSRLS, necessario perché la riconciliazione aggiorna stati worker/job e registra eventi audit. Non usare il ruolo amministrativo delle migrazioni. Per più installazioni, avviare un servizio separato per ciascun ID con configurazione isolata.

### Monitor automatico dei worker e recupero lease

Ogni heartbeat ricevuto dal worker attivo avvia anche una riconciliazione limitata alla propria installazione:
- i worker in stato `online`, `busy` o `degraded` senza heartbeat negli ultimi 120 secondi vengono marcati `offline`;
- il cambio di stato viene registrato nella Security Audit Chain;
- i job `assigned` o `running` assegnati a worker offline/scaduti vengono recuperati: il tentativo diventa `timed_out`, il job torna `queued` con backoff oppure passa a `dead_letter` dopo il limite dei tentativi;
- le query usano scope installazione, lock e `SKIP LOCKED` per ridurre le collisioni fra processi.

Il timeout di 120 secondi è un parametro iniziale dell'alpha, non uno SLA approvato. Il monitor viene eseguito quando almeno un worker valido invia heartbeat o richiede un job: non è ancora un daemon autonomo, quindi non rileva nuove scadenze se tutti i worker sono spenti. Per tale scenario resta da realizzare un reconciler schedulato per installazione. 

## Riconciliazione e verifica integrità dello storage

Il comando amministrativo read-only è:

`python -m app.security.storage_reconciliation --installation-id <UUID>`

Eseguirlo da `backend` con `MOSAIC_DATABASE_URL` configurato su un ruolo DB con accesso RLS limitato all'installazione richiesta e con le credenziali storage dedicate al reconciler. Per S3 configurare `MOSAIC_S3_BUCKET`, endpoint/regione e credenziali read-only. Il reconciler deve poter listare le versioni e leggere la versione esatta per verificarne i byte; non deve poter caricare o cancellare oggetti.

Il report JSON:
- confronta i riferimenti `EvidenceFile` con le versioni osservate e segnala `missing`, `orphaned` e delete marker;
- per ogni versione referenziata e disponibile, legge i byte a blocchi e ricalcola SHA-256 o SHA-384 secondo `hash_algorithm`;
- confronta anche la dimensione effettiva con `size_bytes`;
- marca il provider `review_required` in caso di mismatch, algoritmo non supportato, dimensione diversa o errore di lettura;
- restituisce solo metadati/digest, mai i byte del file.

Codice di uscita: `0` se lo stato è `ok`, `2` se è richiesta revisione o il provider non è verificabile. Conservare il report in un archivio amministrativo protetto, associandolo all'Installation ID e al timestamp. Non considerare un digest corrispondente come prova di autenticità della fonte, veridicità o completezza storica. Il comando non esegue backup, restore, cancellazioni o verifica Object Lock/WORM.


### Keyring Ed25519 per i checkpoint audit
Configurazione opzionale:
- \`MOSAIC_AUDIT_SIGNING_KEYRING\`: JSON con \`key_id: chiave privata Ed25519 Base64 URL-safe\` (32 byte).
- \`MOSAIC_AUDIT_VERIFY_KEYRING\`: JSON con \`key_id: chiave pubblica Ed25519 Base64 URL-safe\` (32 byte).
- \`MOSAIC_AUDIT_ACTIVE_KEY_ID\`: ID della coppia attiva per le nuove firme.

Ogni nuovo checkpoint registra \`signing_key_id\`; la verifica seleziona la chiave pubblica associata a ciascun checkpoint, così le firme precedenti restano verificabili dopo il cambio della chiave attiva. Le chiavi pubbliche storiche devono essere conservate finché esistono checkpoint firmati con i relativi ID. L'assenza di una chiave storica produce verifica negativa/fail-closed. I checkpoint precedenti alla migrazione mantengono \`signing_key_id = NULL\` e usano la configurazione legacy \`MOSAIC_AUDIT_KEY_ID\` (default) e \`MOSAIC_AUDIT_VERIFY_KEY\` / chiave pubblica derivata dalla privata legacy.

Il keyring configurato tramite environment/secret manager è un meccanismo applicativo, non un'integrazione KMS/HSM. Distribuzione sicura, generazione, backup, revoca, recovery, approvazione a doppio controllo e audit del provider restano da integrare e verificare. Non rimuovere una chiave pubblica storica se è ancora necessaria a checkpoint conservati.


## Keyring Ed25519 per i checkpoint audit
- `MOSAIC_AUDIT_SIGNING_KEYRING`: JSON `key_id: chiave privata Ed25519 Base64 URL-safe` (32 byte).
- `MOSAIC_AUDIT_VERIFY_KEYRING`: JSON `key_id: chiave pubblica Ed25519 Base64 URL-safe` (32 byte).
- `MOSAIC_AUDIT_ACTIVE_KEY_ID`: ID della coppia attiva per le nuove firme.

Ogni nuovo checkpoint registra `signing_key_id`; la verifica seleziona la chiave pubblica associata a ciascun checkpoint, così le firme precedenti restano verificabili dopo il cambio della chiave attiva. Le chiavi pubbliche storiche devono restare disponibili finché esistono checkpoint firmati con i relativi ID. L'assenza di una chiave storica produce verifica negativa/fail-closed. I checkpoint precedenti alla migrazione 0024 mantengono `signing_key_id = NULL` e continuano a usare la configurazione legacy `MOSAIC_AUDIT_KEY_ID` e `MOSAIC_AUDIT_VERIFY_KEY` (o la chiave pubblica derivata dalla privata legacy).

Il keyring environment/secret manager non equivale a KMS/HSM. Generazione, distribuzione sicura, backup, revoca, recovery, approvazione a doppio controllo e audit del provider restano da integrare e verificare. Non rimuovere una chiave pubblica storica se è ancora necessaria a checkpoint conservati.
