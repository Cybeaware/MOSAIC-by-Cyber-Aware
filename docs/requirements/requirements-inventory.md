# MOSAIC — Inventario dei requisiti

**Fonte normativa di progetto:** MOSAIC_Specifica_Tecnica_per_AI.pdf, versione 1.0, 03/12/2026.  
**Stato del documento:** baseline F0; non certifica implementazione o verifica.

## Legenda

- **APPROVATO**: decisione approvata nella specifica.
- **PROPOSTA**: soluzione suggerita, da valutare prima di adottarla.
- **APERTO**: decisione non presa.
- **DA VERIFICARE**: richiede prova tecnica, legale, commerciale o di sicurezza.
- **IMPLEMENTATO PARZIALMENTE**: esiste una parte nel prototipo, ma non soddisfa il requisito completo.
- **NON IMPLEMENTATO**: non risulta presente nel codice esaminato.
- **NON VERIFICATO**: non è stata eseguita una prova documentata.

Lo stato della decisione e quello dell'implementazione sono distinti: un requisito approvato non è automaticamente implementato.

## Inventario per sezione

| Sezione | Ambito | Stato decisionale nella specifica | Stato nel repository / attività |
|---|---|---|---|
| 0 | Regole vincolanti, gestione modifiche, ambienti autorizzati | APPROVATO | Baseline registrata; applicare la disciplina di stato e autorizzazione a ogni milestone |
| 1 | Identità prodotto, finalità, pubblico, marchio | APPROVATO per identità e finalità; verifica marchio APERTA | Nome e branding presenti; verifica marchio/dominio non svolta |
| 2 | Distribuzione SaaS, Dedicated, Self-hosted | D-001 APPROVATO | Compose self-hosted di sviluppo presente; SaaS e Dedicated non implementati; nessun fork del core |
| 3 | Control plane, worker, orchestrazione distribuita | D-002 APPROVATO | Worker alpha con identità macchina e job scope per installazione; control plane distribuito, federation, pool multi-regione e orchestrazione resiliente NON IMPLEMENTATI |
| 4 | Storage ibrido, classificazione, destinazioni | D-003 APPROVATO; dettagli crittografia/retention APERTI | PostgreSQL per dati strutturati; adapter filesystem e S3-compatible; provider e VersionId conservati per oggetto; S3 richiede versioning e SSE AES256/SSE-KMS; ruolo runtime senza permessi delete; Object Lock/WORM, Redis cache, KMS/HSM gestito, retention e lifecycle NON IMPLEMENTATI |
| 5 | Identità, autenticazione, MFA, SSO, sessioni | D-004 APPROVATO; SCIM pianificato | Login email/password Argon2id, sessioni hashate/revocabili, MFA TOTP e bootstrap Owner presenti; passkeys, recovery, verifica e-mail automatizzata, OIDC/SAML/SCIM e link identità esterne NON COMPLETATI |
| 6 | RBAC + ABAC, PDP/PEP, deny-by-default, SoD | D-005 APPROVATO | Matrice RBAC, valutazione ABAC, clearance per membership e controlli server-side implementati nell'alpha; test RLS runtime/cross-tenant presenti; policy administration completa e test di sicurezza indipendenti NON COMPLETATI |
| 7 | Organizzazioni, team, inviti, ruoli, indagini, autonomia | Decisioni funzionali approvate; dettagli tecnici da consolidare | Organizzazioni/membership, indagini, Owner/Admin/Operator/Viewer, inviti monouso per account esistenti, partecipanti e trasferimento Owner presenti; team/unità avanzati, SCIM, inviti cross-org e workflow completi NON IMPLEMENTATI |
| 8 | Evidenze, acquisizioni, originali, derivati, provenienza, catena di custodia | Decisioni approvate | Upload, hash, validazione, acquisizioni, custody append-only e security audit accessi; ricostruzione/verifica della custody tramite collegamenti `previous_hash` (non timestamp/UUID), rilevamento fork, eventi orfani e hash duplicati; record `evidence_files` immutabili via trigger PostgreSQL con provider e VersionId; lettura/verifica/download della versione registrata; verifica SHA-256 lato client dei byte scaricati prima di salvarli, con blocco fail-closed in assenza di digest valido o in caso di mismatch; header `X-Content-SHA256` esposto esplicitamente via CORS (con test preflight) per consentire al browser di verificare il digest; report di riconciliazione read-only con confronto inventario, ricalcolo streaming SHA-256/SHA-384 e controllo dimensioni per oggetti referenziati; ispezione opzionale SHA-256/dimensione in streaming per oggetti orfani; registro immutabile degli intenti di scrittura trasformazione e correlazione degli oggetti orfani con digest/dimensione attesi; la correlazione è fail-closed anche quando i byte letti coincidono ma i metadati dimensionali dell'inventario provider sono incoerenti; nessuna cancellazione o recupero automatico; registrazione di file derivati tramite `POST /api/v1/evidence/{evidence_id}/files/{source_file_id}/derivatives`, con SHA-256 calcolato sui byte caricati; tabella `evidence.evidence_transformations` con edge input/output, scope tenant vincolato da FK composite, output univoco, RLS FORCE e trigger append-only; metadati tool/versione/configurazione, audit e custody event; UI per caricamento del derivato, genealogia e download verificato; l'endpoint di caricamento manuale registra un output trasformato esternamente e non esegue né certifica il tool dichiarato; runner containerizzato allowlistato per normalizzazione UTF-8, con digest immagine fissato e registrazione automatica del derivato; pipeline generale per strumenti di terze parti, Object Lock, copie indipendenti e verifiche esterne NON COMPLETATI |
| 9 | Knowledge graph, entity resolution, relazioni temporali | Decisioni approvate | Entità, identificatori, attributi, osservazioni e relazioni per indagine presenti; merge/split tracciato, risoluzione entità e correlazioni temporali avanzate NON COMPLETATI |
| 10 | Classificazione, motore deterministico, AI e supervisione umana | Decisioni approvate | Livelli classificazione, ereditarietà investigazione/evidenza, clearance ABAC e richieste di declassificazione con SoD presenti; motore policy completo, AI controllata e valutazione statistica NON IMPLEMENTATI |
| 11 | PostgreSQL, 12 schemi, convenzioni, RLS e migrazioni | APPROVATO | 12 schemi PostgreSQL, migrazioni Alembic fino a `0033_evidence_storage_write_intents`, RLS FORCE e ruoli runtime/reconciler NOBYPASSRLS; CI per l'ultima migrazione DA VERIFICARE |
| 12 | Progettazione domini e decisioni DB-01…DB-70 / P-01…P-04M/N | Decisioni di disegno approvate; DDL P-04 precedente non approvato né testato | Modelli/migrazioni dei domini principali presenti; non tutti i 70 dettagli DB e vincoli avanzati della specifica sono implementati o verificati |
| 13 | API versionate, OpenAPI, worker API, messaggistica, Outbox/Inbox | PROPOSTA; framework/broker APERTI | FastAPI `/api/v1` e API interna worker presenti; Outbox/Inbox transazionali con event_key atomica, hash payload, lease token, retry/backoff, Dead Letter persistente e deduplicazione Inbox con payload conflict; dispatcher e trasporto verso broker esterno NON IMPLEMENTATI; contratti OpenAPI versionati formalmente e schema evolution completa NON COMPLETATI |
| 14 | Client Windows e UX | PROPOSTA; framework desktop APERTO | Frontend React web responsive presente; client Windows WPF/WinUI e secure token storage desktop NON IMPLEMENTATI |
| 15 | Audit sicurezza/operazioni/attività, integrità e attestazioni | Decisioni e obiettivi approvati | Security audit, attività investigativa e custody hash-chain; checkpoint Merkle Ed25519 con key ID; keyring MFA e keyring Ed25519 con verifica chiavi pubbliche storiche; scheduler one-shot/daemon scoped per installazione. Migrazione 0024 aggiunge signing_key_id nullable per compatibilità legacy. KMS/HSM gestito, TSA/RFC3161 esterno, archivio WORM indipendente, orchestrazione rotazione/recovery e audit operativo completo NON IMPLEMENTATI; CI nuova DA VERIFICARE |
| 16 | Retention, privacy, cifratura, backup, DR, RPO/RTO | Architettura ibrida approvata; parametri e fornitori APERTI | Cifratura TOTP AES-256-GCM con keyring versionato e supporto legacy; keyring Ed25519 con identificazione della chiave di firma e verifica storica; adapter S3 supporta SSE-S3/SSE-KMS provider-side; policy retention/legal hold/deletion registry senza purge fisico; manifest SHA-256 manuale e gate post-restore read-only. KMS/HSM gestito, orchestrazione rotazione/recovery, backup automatici, restore end-to-end, purge fisico, envelope encryption generale e DR NON IMPLEMENTATI |
| 17 | Manifest moduli, fonti, limiti e policy d'uso | Decisioni approvate | Manifest versionati, schema output, catalogo e worker locale allowlist; alpha esegue solo fixture sintetiche senza rete; moduli OSINT esterni autorizzati, firma pacchetti e sandbox distribuita NON IMPLEMENTATI |
| 18 | Report, ricerca, integrazioni e segreti | Direzioni approvate/proposte; provider APERTI | Ricerca per indagine, report JSON e pacchetto ZIP con manifest/hash; PDF/DOCX, allegati completi, integrazioni SSO/SCIM, vault/adapter esterni NON IMPLEMENTATI |
| 19 | Piani, licenze, quote e commercializzazione | PROPOSTA; prezzi/termini APERTI | NON IMPLEMENTATO; prezzi, piani, billing, licenze e supporto restano aperti |
| 20 | Ambienti, deployment, aggiornamenti, monitoraggio | Direzioni approvate; dettagli da definire | Docker Compose sviluppo con PostgreSQL, migrazioni, ruoli runtime e reconciler, API, frontend e comando operations per report storage read-only; CI valida Compose e costruisce immagini; HA, ambienti SaaS/Dedicated, update firmati, osservabilità/monitoraggio e DR NON IMPLEMENTATI |
| 21 | Piano di validazione V-01…V-10 | PIANO APPROVATO, TEST NON ESEGUITI | Ultimo run backend osservato sul commit `fd4e696`: 113 test passati, 1 fallito, 1 saltato; migrazioni superate. Il fallimento ha rilevato che `graph.verify` era ancora concesso a Operator. La matrice nel branch corrente è stata corretta per lasciare tale azione solo a Owner; nuova CI sul commit correttivo IN ATTESA/DA VERIFICARE. Il piano V-01…V-10 completo (calibrazione statistica, carico, DR, AI, crypto e altre prove) NON ESEGUITO |
| 22 | Stack proposto e fasi F0–F7 | Stack PROPOSTO; fasi definite | FastAPI, PostgreSQL, React, Docker e boto3/S3 adapter in alpha; broker durevole, Object Lock, KMS/HSM gestito, client Windows e servizi distribuiti restano da valutare/implementare |
| 23 | Requisiti non funzionali e parametri aperti | Vincoli approvati; SLO/quote/retention/RPO/RTO APERTI | Test unit/integration e CI presenti; benchmark, SLO, carico, latenza, quote e obiettivi RPO/RTO NON VERIFICATI |
| 24 | Istruzioni operative per l'IA | APPROVATO | Tracciabilità requisiti/decisioni documentata; applicare le istruzioni a ogni milestone e revisione |
| 25 | Contenuto minimo di ogni consegna | APPROVATO | Repository, Docker dev, migrazioni, API, test, README e threat model presenti; non è una consegna production-ready né una certificazione |
| 26 | Glossario | APPROVATO | Da mantenere coerente con API, modelli e documentazione |

## Dipendenze principali

1. **Identità e autorizzazioni** precedono l'esposizione multiutente, la collaborazione, le API di dati e l'accesso dei worker.
2. **Modello organizzativo e tenant context** precedono l'isolamento SaaS, le policy RLS e i test cross-tenant.
3. **Classificazione e PDP/PEP** devono essere applicati prima di ricerca, cache, esportazioni, AI, worker e condivisione.
4. **Modello evidence/provenance** precede catena di custodia, graph, report e attestazioni forensi.
5. **Outbox/Inbox, idempotenza e orchestrazione** precedono l'esecuzione distribuita affidabile.
6. **KMS, backup, retention e audit** precedono qualsiasi dichiarazione di idoneità alla produzione.
7. Le decisioni PROPOSTA/APERTA/DA VERIFICARE richiedono ADR o test prima di diventare scelte implementative vincolanti.

## Funzionalità esistenti da preservare durante la migrazione

- Creazione e consultazione delle indagini di base.
- Caricamento di file con limite prototipale di 25 MB.
- Calcolo SHA-256 lato server.
- Verifica del digest rispetto al valore registrato.
- Download dei file.
- Interfaccia React esistente.

Queste funzioni non equivalgono a immutabilità forense, autenticità della fonte, provenienza verificata o catena di custodia completa.

## Regola di completamento

Ogni requisito dovrà avere: ID tracciabile, criterio di accettazione, componente proprietario, dipendenze, test, evidenza del risultato e stato aggiornato. Nessun test viene marcato superato senza output riproducibile.

## Revisione di sicurezza incrementale — 03/12/2026

Durante la revisione del flusso di autenticazione e del knowledge graph sono state applicate due correzioni:

- La risposta di login include ora `user.mfa_verified`, oltre al campo top-level, perché il client React conserva l'oggetto `user` come stato di sessione.
- L'azione `graph.verify` è concessa esclusivamente al ruolo Owner. Admin e Operator possono continuare a operare sulle altre capacità esplicitamente previste, ma non confermare una relazione come verificata.

È stato aggiunto un test unitario che verifica la matrice Owner/Admin/Operator per `graph.verify`. **Esito del nuovo test: IN ATTESA DI ESECUZIONE CI**; non viene conteggiato nei 95 test precedentemente riportati come superati.


## Aggiornamento CI e autorizzazioni — 03/12/2026

Il run backend `47151602910` ha eseguito le migrazioni fino a `0013` con esito positivo, quindi i test hanno riportato **113 passed, 1 failed, 1 skipped**. Il test fallito (`test_only_owner_can_verify_knowledge_graph_relationships`) ha individuato una regressione: `graph.verify` risultava ancora nella matrice Operator sul commit testato. Nel branch `feature/frontend-postgres-api` la matrice è ora verificata nel sorgente con `graph.verify` presente soltanto nel set Owner. Il commit di documentazione della policy è `5400e3672055a99588502842dffa714a7478a966ff7ec71e3afdb28e8503eb56`; al momento della revisione non risultano ancora workflow associati a questo commit, quindi la correzione è **non ancora confermata da CI**. Il frontend build del run `47151603327` è invece risultato `success`.


## Avanzamento orchestrazione worker — 03/12/2026

Nel branch `feature/frontend-postgres-api` è stato aggiunto un backoff esponenziale limitato per i job falliti: 2, 4, 8, 16, 32, 64 secondi e poi massimo 300 secondi. Il timestamp del prossimo tentativo è restituito dall'endpoint interno e registrato nell'evento di audit. Aggiunti test unitari per crescita, limite massimo e input non validi (`backend/tests/test_worker_retry_policy.py`). Questi test sono stati aggiunti al repository, ma **non risultano ancora eseguiti da CI** sul commit `f5a552f`. Restano da completare e validare il transactional Outbox/Inbox, DLQ amministrabile, orchestrazione multi-worker completa e riconciliazione dopo indisponibilità.


## Outbox/Inbox durevoli — 03/12/2026

Nel branch `feature/frontend-postgres-api` è stata aggiunta la migrazione `0014_outbox_inbox` e i modelli PostgreSQL tenant-scoped `operations.outbox_events` e `operations.inbox_messages`, entrambi con RLS abilitata e forzata. Le primitive `backend/app/operations/outbox.py` implementano enqueue nella transazione chiamante, claim concorrente con `FOR UPDATE SKIP LOCKED`, lease di 2 minuti, retry con backoff e DLQ dopo 12 tentativi, marcatura pubblicazione e deduplicazione Inbox tramite chiave univoca consumer/message/installazione. La creazione di un job inserisce ora `job.created` nell'Outbox nella stessa transazione del job; il test end-to-end verifica tale evento. È stato aggiunto `backend/tests/test_outbox_inbox_integration.py` per lifecycle e deduplicazione. **Non è ancora un dispatcher broker completo**: il trasporto NATS/RabbitMQ, il processo dispatcher sempre attivo, la gestione operativa DLQ e la riconciliazione sono ancora da realizzare e verificare. La migrazione 0014 e i nuovi test non sono ancora confermati da CI sul commit corrente.


## Report PDF/DOCX — 03/12/2026

Aggiunti gli endpoint `POST /api/v1/investigations/{id}/report/export/pdf` e `/docx`. Entrambi applicano il controllo `report.export`, ricostruiscono il report tramite il percorso autorizzativo esistente, includono la classificazione, le sezioni investigative e le avvertenze sui limiti probatori, registrano l'evento di export e restituiscono l'hash SHA-256 nell'header. Dipendenze `reportlab` e `python-docx` aggiunte al backend; il test OpenAPI verifica la registrazione della nuova route. La generazione effettiva dei file, la compatibilità Unicode completa, la gestione di report molto grandi e i test di integrazione end-to-end sono **DA VERIFICARE** in CI.


### Revisione Outbox/Inbox e DLQ — 03/12/2026

Durante la revisione di coerenza tra modelli SQLAlchemy e migrazione è stata rilevata una discrepanza: i modelli Outbox/Inbox erano stati estesi con chiavi di idempotenza, hash payload, lease token, stato Inbox e archivio Dead Letter, mentre la migrazione 0014 iniziale non conteneva ancora tutte le colonne. La migrazione 0014 è stata aggiornata per riflettere il modello effettivo, inclusa `operations.dead_letter_events`, vincolo composito di tenant scope, indici e RLS FORCE su tutte e tre le tabelle. Il test PostgreSQL è stato aggiornato per usare i contratti correnti (dispatcher ID, lease token, payload Inbox) e verificare anche la creazione della DLQ al dodicesimo tentativo. **Verifica CI ancora pendente**: non dichiarare la migrazione applicata né i test superati finché non esiste un run verde sul commit aggiornato.


### Dispatcher Outbox broker-agnostico — 03/12/2026

Aggiunto `backend/app/operations/dispatcher.py`: acquisisce un batch con lease e token, chiude la transazione PostgreSQL prima dell'I/O esterno, invoca un publisher sostituibile, marca `published` solo dopo il ritorno positivo del publisher (ACK), e riprogramma gli errori con retry/DLQ senza registrare messaggi di eccezione potenzialmente sensibili. In caso di crash dopo l'ACK ma prima del commit è possibile una riconsegna: la semantica è quindi at-least-once e i consumer devono usare Inbox/idempotenza. Test PostgreSQL estesi con publisher sintetico di successo e fallimento. **Il broker reale e il processo daemon/supervisor restano da integrare** dopo benchmark/decisione NATS vs RabbitMQ; non viene dichiarata una pipeline distribuita in produzione.


### Copertura test Outbox/Inbox — aggiornamento

I test PostgreSQL includono ora anche: ACK del publisher sintetico e stato `published`, errore di pubblicazione e riprogrammazione, creazione della Dead Letter al dodicesimo tentativo, deduplicazione Inbox per payload identico, rifiuto del riuso di `message_id` con payload differente e rifiuto del riuso di `event_key` con payload differente. Questi sono test scritti nel repository ma **non ancora eseguiti/confermati da CI** sul commit corrente.


## Gestione amministrativa DLQ — 03/12/2026

Nel branch `feature/frontend-postgres-api` sono stati aggiunti gli endpoint:

- `GET /api/v1/operations/dead-letters`: elenca gli eventi non risolti (o include i risolti su richiesta), con limite massimo 100. Non restituisce il payload dell'evento.
- `POST /api/v1/operations/dead-letters/{dead_letter_id}/resolve`: registra un riferimento amministrativo e l'istante UTC di risoluzione. Non ripubblica il messaggio, non cambia il payload e non dichiara completata la consegna al sistema esterno.

Entrambe le operazioni richiedono un Owner attivo con MFA. Letture e risoluzioni vengono aggiunte alla catena Security Audit. Sono stati aggiunti test di contratto per registrazione rotte e requisito di autenticazione; l'esecuzione CI di questi test è **IN ATTESA/DA VERIFICARE**.

La DLQ non dispone ancora di una procedura di replay controllato, approvazione a doppio controllo, adapter broker reale o daemon di dispatch sempre attivo. La risoluzione amministrativa è una registrazione di trattamento, non prova dell'avvenuta consegna.


## Ciclo credenziali worker — 03/12/2026

Aggiunto `POST /api/v1/workers/{worker_id}/credentials/rotate`:
- accesso riservato a Owner/Admin con MFA;
- verifica installazione e stato del worker;
- rifiuta worker revocati o in quarantena;
- revoca tutte le credenziali precedenti attive e crea un nuovo token casuale;
- persiste esclusivamente l'hash del token;
- restituisce il token una sola volta e registra l'evento nella catena Security Audit.

Aggiunti test di contratto per registrazione endpoint, autenticazione e presenza della revoca. I test non risultano ancora eseguiti da CI al momento dell'aggiornamento. Il provisioning e la revoca già esistenti, insieme a heartbeat e recupero dei lease scaduti nel worker API, non equivalgono ancora a un orchestratore sempre attivo: daemon di monitoraggio, scheduler di riconciliazione e adapter broker restano da realizzare.


## Quarantena controllata dei worker — 03/12/2026

Aggiunto ciclo di quarantena per worker sospetti:
- `POST /api/v1/workers/{worker_id}/quarantine`: riservato a Owner attivo con MFA; imposta lo stato `quarantined`, conserva identità e credenziali, che l'autenticazione interna rifiuta mentre il worker è isolato.
- `POST /api/v1/workers/{worker_id}/release-quarantine`: riservato a Owner attivo con MFA; riporta il worker a `registered`, azzera l'ultimo heartbeat e richiede un heartbeat nuovo prima di considerarlo operativo.
- Entrambe le transizioni sono registrate nella catena Security Audit. Un worker revocato non può essere riabilitato tramite questo flusso.

La quarantena non termina sincronicamente i job già in esecuzione: la loro lease viene recuperata dal meccanismo di riconciliazione quando un worker abilitato interroga la coda. Un monitor/daemon autonomo e la riconciliazione pianificata restano mancanti. Test di contratto delle rotte e dell'autenticazione aggiunti; esecuzione CI non ancora confermata.


## Monitoraggio heartbeat e recupero job — 03/12/2026

Il ciclo heartbeat ora esegue una riconciliazione limitata alla singola installazione: marca offline i worker online/busy/degraded senza heartbeat entro la soglia alpha di 120 secondi, registra il cambio nella Security Audit Chain e recupera i job assegnati a worker offline/scaduti. I tentativi attivi diventano `timed_out`; i job vengono rimessi in coda con backoff oppure portati in `dead_letter` dopo il limite previsto. La stessa riconciliazione viene eseguita prima dell'assegnazione di nuovi job.

Aggiunti test deterministici per la soglia heartbeat. Il monitor è attivato dagli heartbeat dei worker validi: non è ancora un processo schedulato indipendente e non opera quando tutti i worker sono spenti. Timeout 120 secondi = configurazione iniziale alpha, non requisito/SLA approvato. CI non ancora confermata.


### Worker reconciler indipendente (2026-12-03)
- Aggiunto `backend/app/operations/worker_reconciler.py`, eseguibile una tantum per installazione con `python -m app.operations.worker_reconciler --installation-id <UUID>`. Può essere invocato da cron, systemd timer o scheduler del deployment; non è un daemon installato o attivato automaticamente.
- Il reconciler apre una transazione tenant-scoped tramite `tenant_session`, imposta il contesto RLS e richiama le stesse routine di rilevamento worker scaduti e recupero job usate dal monitor heartbeat.
- Timeout attuale 120 secondi: valore operativo provvisorio/proposta da configurare e validare in deployment, non requisito definitivo della specifica. Limite batch 100 per ciclo.
- Aggiunta la funzione pura `_is_heartbeat_stale` usata dai test di soglia; prima mancava nel modulo importato dai test.
- Non è ancora presente un servizio scheduler always-on, una configurazione systemd/Kubernetes/Compose o test d'integrazione PostgreSQL per il processo schedulato. Esecuzione e permessi del ruolo runtime devono essere verificati prima dell'uso.


### Politica di scheduling worker (2026-12-03)
- Estratta in `_worker_compatible_with_job` la verifica di compatibilità prima dell'assegnazione: stato esclusivamente `online`, versione worker compatibile, capacità dichiarate, CPU/RAM minime, timeout massimo corrente, clearance worker e modulo, policy di rete e tipi di sorgente.
- La valutazione è fail-closed: manifest malformati, capacità non tipizzate o classificazioni sconosciute non producono assegnazioni.
- Il comportamento corrente continua a consentire soltanto moduli con `network_policy=none` e sorgenti `local_fixture`; non equivale ancora a un catalogo di policy di rete generale o a un sistema completo di autorizzazione per ogni singola sorgente.
- Aggiunti test unitari per compatibilità, classificazione, risorse, stato, versione, sorgenti e manifest non validi. I test sono stati aggiunti ma non eseguiti/validati dalla CI al momento della modifica.
- Il limite di timeout di 60 secondi e il requisito di worker `online` sono parametri operativi attuali, da riesaminare tramite ADR prima di ampliarli.


### Priorità e scadenze dei job (2026-12-03)
- Aggiunti ai job `priority` (0–100, default 0) e `deadline_at` (timestamp con fuso orario esplicito, opzionale). I valori sono configurabili dal chiamante autorizzato al momento della creazione.
- Lo scheduler ordina i job eleggibili per priorità decrescente, scadenza crescente (quelle assenti per ultime), data di creazione crescente e UUID come spareggio deterministico. `FOR UPDATE SKIP LOCKED` resta attivo per il claim concorrente.
- Aggiunta migrazione Alembic `0016_job_priority_deadline` con vincolo di intervallo e indice per la coda.
- L'idempotenza confronta anche priorità e scadenza: riutilizzare la stessa chiave con parametri diversi produce conflitto.
- Il range 0–100 è una scelta implementativa proposta, non un valore normativo approvato dalla specifica. Le scadenze non costituiscono SLA né garantiscono completamento entro il termine.
- Durante questa modifica è stata corretta una sintassi incompleta nelle CheckConstraint dei modelli Outbox/Inbox, allineandole ai vincoli già previsti dalla migrazione 0015.
- Test unitari aggiunti per default, range e timestamp timezone-aware; esecuzione CI e migrazione PostgreSQL ancora da verificare.


### Scadenze effettive della coda (2026-12-03)
- La selezione dei job eleggibili ora applica realmente l'ordinamento: priorità decrescente, scadenza crescente con valori null in coda, creazione crescente e ID come spareggio deterministico. L'ordinamento non è applicato al solo recupero dei lease.
- Prima del claim, il worker chiude i job ancora `queued` con `deadline_at <= now`, impostando `timed_out`, `completed_at` e cancellando `next_attempt_at`. Viene registrato un evento audit `worker.job.deadline_expired` con attore tecnico.
- La stessa riconciliazione viene eseguita durante heartbeat e richiesta di claim. Il monitor processa fino a 500 job scaduti per invocazione; la coda residua viene elaborata alle invocazioni successive.
- La scadenza viene applicata soltanto ai job ancora in coda. I job già assegnati o in esecuzione non vengono interrotti automaticamente da questa logica; i timeout runtime restano un controllo separato.
- Test unitari aggiunti per transizione terminale e audit. Esecuzione CI e integrazione PostgreSQL non ancora verificate.


### Quote operative per organizzazione (2026-12-03)
- Aggiunta tabella `operations.organization_quotas` con FK composita organizzazione/installazione, vincoli DB, indice e RLS ENABLE/FORCE.
- API `GET/PUT /api/v1/organizations/{organization_id}/quotas`; modifica riservata a Owner/Admin con MFA e motivazione obbligatoria. Le modifiche producono evento nella catena Security Audit con resource_type `organization_quota` e valori precedenti/nuovi.
- Quote attualmente implementate: massimo job in coda, massimo job simultanei e massimo job creati per giorno UTC. Valori predefiniti operativi provvisori: 100, 10 e 1.000. I valori sono configurabili per organizzazione; non rappresentano piani commerciali né sono requisiti approvati dalla specifica.
- La creazione job blocca la riga organizzazione per serializzare i controlli, poi applica le quote coda/giornaliera. La chiave idempotente viene controllata prima del consumo quota.
- Il claim worker blocca la riga organizzazione e non assegna job se il numero di job in stato assigned/running ha raggiunto la quota simultanea.
- Le capacità CPU/RAM dei worker non sono state inserite in queste quote perché il modello corrente registra worker a livello installazione, non organizzazione. Il loro dimensionamento richiede una decisione architetturale distinta.
- I test unitari/contrattuali sono stati aggiunti; migrazione PostgreSQL, concorrenza multi-worker e CI restano DA VERIFICARE. Le quote non costituiscono SLA.


## Organizzazioni, inviti e team — ampliamento funzionale (2026-12-03)

### Membership organizzative
- Aggiunta API `PATCH /api/v1/organizations/{organization_id}/memberships/{user_id}` per aggiornare ruolo (Admin/Operator/Viewer), stato (active/suspended/revoked) e scadenza UTC.
- Il ruolo Owner non è modificabile da questo endpoint; l'auto-modifica è negata; un Admin non può modificare una membership Admin né assegnare il ruolo Admin. Owner/Admin con MFA e motivazione obbligatoria. Ogni modifica è inserita nella Security Audit Chain.
- La dipendenza di autenticazione rilegge le membership attive a ogni richiesta: sospensione/revoca/expiry escludono l'utente dalle richieste successive. Le sessioni globali dell'identità non vengono revocate automaticamente, poiché l'utente può appartenere ad altre organizzazioni.

### Inviti organizzativi
- Aggiunta tabella `organizations.organization_invitations`, token monouso salvato solo come hash, RLS ENABLE/FORCE, scoping per installazione e FK composite per organizzazione, identità e sponsor.
- API create/list/revoke/accept. Creazione riservata a Owner/Admin con MFA; solo Owner può invitare con ruolo Admin. L'accettazione richiede la sessione dell'identità destinataria e attiva/riattiva la membership con ruolo e scadenza dell'invito.
- Limitazione alpha esplicita: sono invitabili solo account già registrati con email verificata nella stessa installazione. Registrazione account, email delivery, inviti cross-installation/federati e onboarding SCIM non sono inclusi in questo slice.
- Token mostrato una sola volta nell'API e nel client; la trasmissione al destinatario deve avvenire tramite canale sicuro esterno. Il backend non invia email.

### Team e unità gerarchiche
- Aggiunti `organizations.teams` e `organizations.team_memberships`, FK composite tenant/org/user, vincoli di ruolo/stato, indici e RLS ENABLE/FORCE.
- API per elenco/creazione/aggiornamento/archiviazione team, elenco membri, aggiunta, sospensione e revoca delle membership di team. Un team figlio deve appartenere alla stessa organizzazione; un team con figli attivi non può essere archiviato. Archiviazione sospende le membership attive.
- Aggiunta UI React "Teams & Units" per selezione organizzazione, creazione team e gestione membership. L'assegnazione richiede l'UUID dell'utente presente nell'organizzazione; il client carica la directory e propone i membri attivi.
- La membership di team non concede da sola accesso a risorse investigative e non sostituisce la membership organizzativa; il controllo autorizzativo resta server-side. Ruoli team `lead/member` sono al momento metadati organizzativi e non attribuiscono permessi applicativi aggiuntivi.

### Stato verifica
- Aggiunti test di contratto per route, validazione slug, scadenze con timezone, ruoli e token. Il frontend è stato esteso con le schermate di team e membership/inviti.
- La migrazione 0018 (team) e 0019 (inviti organizzativi), i vincoli FK/RLS, i test PostgreSQL, le transazioni concorrenti, il build TypeScript e i flussi end-to-end sono DA VERIFICARE fino alla conclusione della CI.
- Nessuna email viene inviata; non dichiarare l'invito notificato. Nessuna approvazione commerciale o federazione cross-installation è implicita in queste API.


### Verifica incrementale organizzazioni e team — 03/12/2026
- Il frontend PostgreSQL è stato compilato con esito positivo nel workflow `Frontend production build` run `47195680091`: installazione dipendenze, build React e build immagine Docker completate. Questo run includeva le schermate Teams & Units, inviti/membership e quote organizzative.
- Il workflow backend run `47195827033` ha applicato con successo l'intera catena Alembic fino a `0019_organization_invitations`. I test hanno riportato **175 passed, 1 failed, 2 skipped**. Il solo fallimento era un test d'integrazione worker che tentava di assegnare un job a un worker ancora nello stato `registered`, senza inviare il primo heartbeat richiesto dalla policy di scheduling. Il test è stato corretto per inviare heartbeat prima del claim; nuovo run backend sul commit `66fb500` in attesa.
- La tabella inviti organizzativi ora ha anche un indice univoco parziale che impedisce più inviti `pending` per lo stesso utente nella stessa organizzazione; gli inviti scaduti vengono marcati `expired` prima di crearne uno nuovo.
- Sospensione/revoca di una membership organizzativa sospende/revoca anche le membership di team attive; la directory team filtra inoltre i membri la cui membership organizzativa è scaduta o non attiva.
- La UI Organization Security comprende anche la modifica delle quote operative. CORS abilita il metodo HTTP PUT necessario per l'endpoint di amministrazione quote.
- Il modello Outbox/Inbox/Dead Letter è stato ricostruito in forma coerente con le migrazioni 0014–0015 dopo che CI aveva individuato una duplicazione/sintassi corrotta nel file SQLAlchemy. La migrazione completa ha poi superato il run 47195827033; i test Outbox/Inbox erano inclusi nei 175 passati.


### Esito CI completo — commit backend 4db29c9 / frontend 76702db (03/12/2026)
- Backend workflow run `47196487538`: **success**. Migrazioni Alembic fino a `0019_organization_invitations`; **176 passed, 2 skipped**; provisioning ruolo runtime; verifica RLS con ruolo runtime; provisioning e verifica ruolo reconciler read-only; validazione Docker Compose; build immagine Docker backend. Tutti gli step richiesti dal workflow sono conclusi con successo.
- Frontend workflow run `47196669142`: **success**. Installazione dipendenze, build React e build immagine Docker frontend concluse con successo sul branch corrente.
- Il fallimento precedente del test worker è stato risolto aggiungendo il primo heartbeat esplicito al test d'integrazione prima del claim. Il nuovo test rispetta la policy: worker registrato non equivale a worker online/schedulabile.
- Questi risultati verificano l'ambiente CI sintetico e le migrazioni fino alla 0019; non sono una certificazione di sicurezza, un test V-01…V-10 completo o una dichiarazione di produzione pronta.


### Condivisione esplicita indagini con team — 03/12/2026
- Aggiunta la relazione tenant-scoped `investigations.investigation_teams` (migrazione `0020_investigation_teams`), collegata con FK composite a indagine e team nella stessa organizzazione/installazione, RLS ENABLE + FORCE e stato revocabile.
- Owner/Admin dell'indagine possono concedere a un team il ruolo `viewer` o `operator`, con scadenza opzionale, e revocare il grant. Il sistema registra l'evento nella catena append-only dell'indagine. Non è consentito concedere ruoli amministrativi attraverso il grant di team.
- L'accesso viene valutato a ogni richiesta: grant team attivo + team attivo + membership team attiva/non scaduta + membership organizzativa attiva/non scaduta + clearance sufficiente. La revoca o scadenza di uno qualsiasi di questi elementi impedisce l'accesso successivo.
- Un partecipante individuale esplicitamente sospeso/revocato non riottiene accesso tramite un grant team: il diniego individuale prevale. I grant di team non trasferiscono ownership né permettono gestione partecipanti.
- La lista indagini include anche quelle accessibili tramite team, sempre filtrate per organizzazione, stato, scadenze e clearance. La UI Teams & Units include gestione dei grant e revoche.
- Limite attuale: il grant assegna un ruolo comune a tutti i membri attivi del team; non esiste ancora un override per singolo membro o una sincronizzazione di notifiche. Le verifiche end-to-end con database PostgreSQL sono in CI e non sono ancora state osservate sul commit finale di questa implementazione.


### Condivisione tra organizzazioni — 03/12/2026
- Aggiunta migrazione `0021_investigation_org_shares` e modello `investigations.investigation_organization_shares`: grant esplicito da organizzazione proprietaria a organizzazione destinataria, con FK composite, RLS ENABLE/FORCE, stato revocabile, ruolo e scadenza.
- Owner/Admin dell'indagine possono concedere o revocare accesso a un'organizzazione attiva della stessa installazione. Ruoli ammessi: `viewer` e `operator`; nessuna ownership o amministrazione viene trasferita.
- Gli utenti destinatari accedono solo se hanno membership attiva e non scaduta nell'organizzazione destinataria e clearance sufficiente per la classificazione dell'indagine. Il controllo viene ripetuto a ogni richiesta.
- Le indagini condivise sono incluse nel workspace dell'utente destinatario; le revoche individuali esplicite restano prevalenti. Ogni grant/revoca è registrato nella catena attività dell'indagine.
- Limite attuale: condivisione cross-organization limitata alla stessa installazione. La federazione tra installazioni resta separata e non implementata da questo incremento.


### Evidenze: provenienza e verifica della catena di custodia — 03/12/2026
- L'endpoint `GET /api/v1/evidence/{evidence_id}/provenance` espone, dopo autorizzazione server-side, acquisizioni, file originali/derivati e relative versioni, impronte, validazioni e cronologia della catena di custodia.
- Aggiunto `GET /api/v1/evidence/{evidence_id}/files/{file_id}/download`: consente di scaricare una specifica versione/file originale o derivato, vincolando `file_id`, `evidence_id` e installazione; registra l'accesso e restituisce il digest SHA-256 registrato nell'header `X-Content-SHA256`. Il client deve verificare i byte ricevuti prima di salvarli. La creazione/normalizzazione automatica dei derivati resta separata e non è simulata da questo endpoint.
- La risposta include una verifica ricalcolata dei collegamenti e degli hash degli eventi di custodia. Il risultato attesta solo la coerenza crittografica degli eventi registrati: non prova autenticità della fonte, veridicità o completezza della cronologia.
- La lettura della provenienza genera un evento di audit; la UI Evidence Vault consente di aprire il dettaglio per ogni reperto.
- Corretto il controllo accessi delle evidenze per riutilizzare la decisione completa dell'indagine: membership diretta, grant team e condivisione cross-organizzazione esplicita. Per gli utenti destinatari cross-org viene applicata la clearance dell'organizzazione destinataria anche ai reperti.
- Storage: filesystem resta il provider di sviluppo; adapter S3-compatible usa versioning obbligatorio per ambienti diversi da development/test e SSE AES256 o SSE-KMS. Object Lock/WORM, retention effettiva, backup e KMS lifecycle non sono dichiarati configurati o verificati.


### Annotazioni forensi e pacchetto export — 03/12/2026
- Implementati endpoint autenticati per consultare e aggiungere annotazioni ai reperti: `GET/POST /api/v1/evidence/{evidence_id}/annotations`.
- Tipi distinti e validati: `fact`, `interpretation`, `opinion`. Contenuto obbligatorio, non vuoto dopo trim e massimo 12.000 caratteri.
- Le annotazioni sono append-only a livello database con trigger che rifiuta UPDATE/DELETE. Una correzione deve essere una nuova annotazione, non una modifica retroattiva. Ogni aggiunta genera un evento hash-linked nella catena di custodia e un evento di audit.
- I report JSON e i pacchetti ZIP includono annotazioni, validazioni, eventi di custodia, tutti i file registrati, edge di trasformazione e conteggi nel manifest per ogni reperto.
- Il pacchetto ZIP ora contiene `report.json`, `evidence-manifest.json` e `manifest.json`; quest'ultimo registra dimensioni e SHA-256 dei primi due file. Il manifest delle evidenze conserva classificazione, hash del file originale, conteggio annotazioni/eventi e stato di integrità.
- I byte dei file originali non vengono ancora inclusi nell'archivio: il pacchetto attesta metadati e impronte, non costituisce una copia forense completa dei file.

- La UI Reports & Search espone ora tre formati di esportazione: ZIP con manifest e hash, PDF e DOCX. La generazione dei documenti è implementata lato API; copertura Unicode completa e carichi di grandi dimensioni restano da verificare con V-03 e test dedicati.


### Retention, legal hold e registro cancellazioni — 03/12/2026
- Aggiunto schema operativo tenant-scoped per policy di conservazione, legal hold e registro indipendente delle cancellazioni.
- Categorie configurabili: originali/derivati delle evidenze, attività indagine, audit, log operativi, export, file temporanei e backup.
- Policy configurabili per installazione, organizzazione o indagine. Il periodo effettivo seleziona la conservazione più restrittiva tra le policy applicabili; `retention_days = NULL` rappresenta conservazione senza scadenza. Nessun periodo numerico predefinito viene imposto dalla specifica.
- Legal hold attivabile su indagine o risorsa; il rilascio è esplicito, attribuito e auditato. Le voci già bloccate non vengono riattivate automaticamente, per evitare di ignorare hold sovrapposti.
- Il registro conserva target, scadenza, motivazione, stato e riferimento all'eventuale hold. Le scadenze richiedono timestamp timezone-aware.
- Endpoint protetti da Owner/Admin con MFA e RLS per installazione.
- **Limite dichiarato:** questo incremento non esegue cancellazioni fisiche e non installa un purge scheduler. La cancellazione effettiva, la gestione dei backup/restore e la Deletion Registry indipendente richiedono ancora un esecutore controllato, verifiche e test di ripristino. Nessun dato viene cancellato automaticamente.

- La UI PostgreSQL include la pagina **Retention & Legal Hold**: consente a Owner/Admin con MFA di creare policy a livello installazione, consultare le policy e attivare/rilasciare legal hold sulle indagini. La pagina visualizza il registro delle cancellazioni; la creazione di voci può essere eseguita tramite API.


## Aggiornamento sicurezza crittografica — keyring MFA e checkpoint (03/12/2026)

- MFA: cifratura AES-256-GCM versionata con key ID; nuove cifrature usano la chiave attiva del keyring, i ciphertext legacy restano leggibili con la chiave legacy.
- Audit: ogni nuovo checkpoint registra il key ID Ed25519; la verifica della sequenza seleziona la chiave pubblica storica corrispondente per ciascun checkpoint.
- Compatibilità: i checkpoint precedenti alla migrazione 0024 hanno signing_key_id NULL e sono verificati esclusivamente tramite la configurazione legacy, senza essere reinterpretati con la chiave attiva del keyring.
- Fail-closed: key ID storico assente o non disponibile comporta firma non valida; non è consentito saltare la verifica o sostituire automaticamente la chiave.
- La migrazione 0024 aggiunge una colonna nullable e non modifica i checkpoint storici.
- I keyring applicativi non sono un sostituto di KMS/HSM e non implementano da soli distribuzione, escrow, backup, revoca, recovery, dual control o audit indipendente.
- Test unitari per rotazione, verifica delle chiavi storiche, rifiuto key ID sconosciuti e isolamento delle chiavi legacy aggiunti; esito CI sul nuovo commit DA VERIFICARE.



### Derivati forensi e lineage — 15/12/2026
- Aggiunto `POST /api/v1/evidence/{evidence_id}/files/{source_file_id}/derivatives`: registra un file derivato fornito dall'analista, legandolo al file sorgente specifico e alla stessa acquisizione.
- Il server calcola SHA-256 e dimensione sui byte ricevuti, verifica che il sorgente esista nello storage, conserva la versione storage e registra nome/versione dello strumento, digest SHA-256 della configurazione, note e hash sorgente/output.
- L'operazione genera un evento di catena di custodia e un evento di security audit. I file originali non vengono sovrascritti né cancellati.
- Limite esplicito: il tool di trasformazione è eseguito esternamente. MOSAIC registra i metadati dichiarati dall'operatore, ma non attesta che il tool/versione/configurazione abbiano realmente prodotto quei byte. Esecuzione riproducibile e sandboxata, verifica indipendente della trasformazione e UI guidata restano da implementare.


### Lineage esplicita delle trasformazioni — 15/12/2026
- Aggiunta migrazione Alembic `0031_evidence_transformations` e modello `EvidenceTransformation`.
- La tabella `evidence.evidence_transformations` conserva input file e output file distinti, nome/versione tool, digest della configurazione, note, operatore e timestamp.
- Foreign key composite impediscono di collegare file di evidenze o installazioni differenti; un output può avere una sola trasformazione registrata e input/output non possono coincidere. Il digest SHA-256 della configurazione è validato anche a livello PostgreSQL come 64 caratteri esadecimali minuscoli, oltre alla validazione API.
- RLS FORCE limita le righe all'installazione attiva; trigger PostgreSQL impedisce UPDATE/DELETE. Le trasformazioni sono consultabili dalla provenienza.
- La provenienza calcola anche un controllo di coerenza del grafo: riferimenti mancanti, output non derivati, riferimenti all'originale incoerenti, hash/configurazioni non validi, derivati senza edge e cicli. Il controllo riguarda i metadati registrati: non ricalcola i byte nello storage e non prova l'esecuzione dello strumento.
- Prima di registrare un derivato, l'API rilegge in streaming la versione esatta del file sorgente dallo storage, ricalcola SHA-256 e dimensione e blocca l'operazione con errore `409` se i byte non corrispondono ai metadati registrati; errori di lettura dello storage producono `503`. Questo controllo verifica il sorgente al momento della registrazione, ma non esegue il tool né rende attestata l'esecuzione esterna.
- `EvidenceFile.original_file_id` continua a identificare il file originale di riferimento; la nuova tabella conserva il collegamento immediato input/output anche quando un derivato è sorgente di un altro derivato.
- Evidence Vault ora consente di selezionare un file sorgente, caricare un output già prodotto, indicare tool/versione e configurazione JSON; il browser ordina ricorsivamente le chiavi, serializza il JSON canonico e ne calcola SHA-256 con Web Crypto. Nel record viene inviato il digest, non il JSON grezzo. La UI mostra lo stato del controllo di coerenza, gli eventuali problemi, la genealogia e consente download con verifica SHA-256 lato client.
- Gli export investigativi includono l'elenco dei file (ruolo, hash, dimensione e versione), i collegamenti input/output e i metadati delle trasformazioni; il manifest riporta il conteggio dei file e delle trasformazioni e l'esito del controllo di coerenza della genealogia. Gli eventi di custodia vengono esportati nell'ordine ricostruito tramite `previous_hash`, non timestamp/UUID; in presenza di fork, orfani, radici multiple o hash duplicati restano visibili per revisione ma la catena è marcata non valida. Non vengono inclusi storage key o byte dei file.
- La numerazione dei derivati viene serializzata tramite lock della riga evidenza prima dell'assegnazione della versione.
- Limite: l'operatore fornisce l'output già trasformato e dichiara tool e configurazione. Non esiste ancora un motore di esecuzione trasformazioni sandboxato né una verifica indipendente della riproducibilità.
- Riparato il dispatcher `backend/app/modules/builtin.py`: il file conteneva un separatore di riga letterale `\\n` tra due import, che rendeva il modulo Python non valido; ora importa correttamente `fixture.indicator_normalize` e lo espone tramite allowlist, mantenendo il rifiuto esplicito di chiavi non autorizzate. Aggiunti test unitari per metriche testuali, ispezione URL senza rete, normalizzazione indicatori, input non valido e moduli non allowlistati.
- Il dispatcher valida ora input e output dei moduli `fixture.url_inspect` e `fixture.indicator_normalize` contro gli schemi statici incorporati nel codice, prima di restituire il risultato; gli input con proprietà mancanti o aggiuntive vengono rifiutati. Il modulo `fixture.text_metrics` applica una validazione esplicita dei campi e un limite di 50.000 caratteri.
- Promozione esplicita dei risultati `fixture.indicator_normalize` nel Knowledge Graph: `POST /api/v1/jobs/{job_id}/promote-indicator` richiede permesso `graph.edit`, job completato e output conforme allo schema della versione; crea entità `under_review`, identificatore normalizzato e attributo di provenienza con job, tentativo, versione modulo, hash output e hash dell'indicatore originale. Può ricevere `evidence_id` opzionale: in tal caso verifica che il reperto appartenga alla stessa indagine e che l'operatore disponga di `evidence.read`, quindi crea un'osservazione `suggestion` con confidence configurabile e provenienza del job. L'operazione non copia il valore originale non normalizzato e rifiuta duplicati dello stesso identificatore nell'indagine. L'azione è manuale e auditata; non genera merge o correlazioni automatiche.
- Revisione correlazioni del Knowledge Graph: la generazione deterministica tramite identificativi esatti condivisi crea proposte `pending`; la revisione richiede `graph.verify` e registra accettazione/rifiuto nell'audit. L'endpoint di suggerimento restituisce anche le correlazioni già presenti per l'entità, incluse quelle già revisionate, così una nuova esecuzione non nasconde le proposte in attesa né duplica quelle esistenti. Il punteggio è euristico e non rappresenta una probabilità; l'interfaccia consente all'analista di accettare o rifiutare le proposte. Le correlazioni temporali restano suggerimenti e non provano causalità.
- Report investigativi integrati con il Knowledge Graph: JSON, pacchetto ZIP e documenti PDF/DOCX includono anche le correlazioni con metodo, versione, punteggio, motivazione, timestamp e stato di revisione (`pending`, `accepted`, `rejected`). Il manifest del pacchetto ZIP riepiloga i conteggi per stato. La presenza di una correlazione nel report non la trasforma in un fatto: le proposte pendenti restano chiaramente distinte dalle correlazioni accettate e rifiutate. L'esportazione continua a rispettare lo scope dell'indagine, la classificazione e i controlli di accesso ai reperti.

### Cronologia investigativa: paginazione e verifica integrità — 15/12/2026
- La UI della cronologia attività usa la paginazione server-side dell'endpoint `GET /api/v1/investigations/{investigation_id}/audit/events` (100 eventi per pagina), mostra intervallo e totale e permette di navigare agli eventi precedenti/successivi senza caricare l'intero storico in un'unica risposta.
- Aggiunta l'azione esplicita `Verifica integrità`, che richiama `GET /api/v1/investigations/{investigation_id}/audit/integrity` e presenta il risultato restituito dal server. La verifica riguarda la coerenza della catena hash degli eventi di attività registrati; non prova la veridicità dei contenuti, la completezza rispetto a fatti esterni o l'autenticità dell'identità dell'attore.
- Il cambio di indagine azzera eventi, offset e risultato di verifica nella UI per evitare di mostrare dati o esiti riferiti all'indagine precedente.
- La consultazione e la verifica restano soggette al permesso server-side `audit.read`; non vengono aggiunti endpoint di modifica o cancellazione degli eventi.


### Integrità della cronologia nei report investigativi
- Il report JSON e il pacchetto ZIP includono l'esito della verifica della hash-chain degli eventi dell'indagine: numero eventi, numero digest verificati, estremi della catena, hash terminale e anomalie rilevate.
- Il manifest ZIP riporta un riepilogo compatto con stato valido/non valido e conteggio anomalie, così da rendere immediatamente visibili le incongruenze anche senza aprire il report completo.
- La verifica ricalcola i digest e controlla genesis, collegamenti, fork, eventi scollegati e cicli usando la funzione condivisa di integrità.
- La verifica riguarda soltanto gli eventi presenti al momento dell'export: una catena valida non dimostra completezza storica, veridicità dei contenuti o autenticità delle fonti. I checkpoint firmati e un ancoraggio temporale esterno restano controlli distinti.


### Indice di provenienza investigativa negli export
- Il report JSON include `provenance_index`, un grafo di riferimenti stabile e deterministico che collega reperti, file, trasformazioni, osservazioni, entità, relazioni e correlazioni.
- Gli archi descrivono esclusivamente collegamenti registrati nel database: reperto/file, reperto/osservazione, osservazione/entità, input/output di trasformazione, estremi di relazioni e correlazioni.
- Ogni nodo usa identificativi namespaced (ad esempio `evidence:<id>`, `file:<id>`, `entity:<id>`); i nodi e gli archi sono ordinati deterministicamente. L'indice non deduce relazioni mancanti e non trasforma correlazioni pendenti in relazioni verificate.
- Il manifest ZIP riporta i conteggi di nodi e archi per agevolare controlli automatici. L'indice è un riepilogo di riferimenti e non contiene i byte dei file originali né sostituisce le verifiche di integrità delle singole catene.


### Visualizzatore frontend della provenienza investigativa
- La sezione **Reports & Search** consente di caricare l'indice tramite `GET /api/v1/investigations/{investigation_id}/report`, usando la sessione autenticata e i controlli di autorizzazione del backend.
- La UI consente anche il download diretto del report JSON, oltre agli export ZIP, PDF e DOCX; il JSON scaricato contiene l'indice completo di provenienza restituito dal backend.
- L'analista può selezionare un reperto come nodo iniziale; la UI percorre gli archi in entrambe le direzioni e mostra il componente connesso, i nodi coinvolti e le relazioni/trasformazioni registrate.
- Sono visualizzati i metadati disponibili (tipo nodo, identificativo, hash file, fonte, stato di revisione, confidenza e tool/versione/config digest per le trasformazioni).
- Il cambio di reperto ricalcola il sottoinsieme mostrato sul client; non modifica dati né crea nuove correlazioni.
- Limite: il visualizzatore rappresenta una lista strutturata di nodi e archi, non un motore di inferenza. La connettività indica solo la presenza di riferimenti registrati e non dimostra causalità, autenticità o completezza.


### Primo nucleo di trasformazioni integrate — 27/12/2026
- Aggiunto un registro Python di trasformazioni byte-to-byte con allowlist chiusa: per ora è disponibile soltanto `mosaic.text_utf8_normalize@1.0.0`, che decodifica UTF-8 in modalità strict, può rimuovere il BOM e converte CRLF/CR in LF.
- La configurazione è un oggetto JSON con chiavi esatte; il digest è calcolato dal backend su JSON canonico (chiavi ordinate, separatori compatti, UTF-8 e rifiuto di NaN/Infinity). Il runner non accetta path, comandi shell, nomi di eseguibili o codice fornito dall'utente.
- Sono applicati limiti di 25 MiB all'input e all'output. Il risultato contiene SHA-256 di sorgente/output/configurazione, tool e versione.
- **Limite di sicurezza importante:** questo primo nucleo è una funzione Python allowlistata eseguita nel processo chiamante; non è una sandbox OS/container, non legge direttamente dallo storage, non effettua staging e non persiste file derivati. L'attestazione è esplicitamente `builtin_allowlisted_in_process_not_sandboxed` e non deve essere interpretata come prova di isolamento o riproducibilità indipendente.
- **Stato storico al 27/12, superato dagli incrementi successivi:** in questo primo commit mancavano orchestrazione, staging, persistenza e collegamento API/UI. Le implementazioni successive sono descritte nella sezione «Esecuzione containerizzata e registrazione automatica delle trasformazioni» più avanti in questo documento.
- Aggiunti test unitari per determinismo, digest, rifiuto di tool non allowlistati, UTF-8 non valido, configurazione non valida, NaN e input oltre il limite. Esito test da verificare in CI.


### Isolamento di processo per trasformazioni integrate — 27/12/2026
- Il nucleo allowlistato può ora essere invocato tramite un processo figlio creato con metodo `spawn`, senza riutilizzare il processo API o ereditare connessioni DB aperte tramite fork.
- Il chiamante impone un timeout massimo configurabile tra 1 e 60 secondi (default 10); alla scadenza termina il processo e, se necessario, usa kill. Input/output restano limitati a 25 MiB e il chiamante ricalcola SHA-256 di sorgente, output e configurazione prima di accettare il risultato.
- L'attestazione restituita è `builtin_allowlisted_spawn_process_not_os_sandbox`. Il figlio mantiene identità OS, ambiente e permessi di rete del servizio: questa modalità **non** è isolamento contro codice ostile, non fornisce limiti OS di memoria/CPU e non deve essere usata per moduli di terze parti.
- Sono stati aggiunti test per esecuzione nel processo figlio, rifiuto tool non allowlistati, timeout, digest e timeout non valido. I test sono aggiunti al repository, ma l'esecuzione deve ancora essere confermata da una CI con runner disponibile.
- **Stato storico di questo incremento:** il collegamento al runner container e alla pipeline di persistenza è stato completato in un incremento successivo, descritto nella sezione «Esecuzione containerizzata e registrazione automatica delle trasformazioni». L'endpoint di upload manuale dei derivati continua a esistere separatamente e resta una registrazione di output esterno dichiarato dall'operatore.


### Esecuzione containerizzata e registrazione automatica delle trasformazioni — 27/12/2026
- Aggiunto un runner Docker dedicato (`backend/Dockerfile.evidence-transform-runner`) e un entry point che espone esclusivamente `mosaic.text_utf8_normalize@1.0.0`. Non accetta shell, path, comandi o codice arbitrari.
- L'adattatore host è opt-in e Linux-only. Richiede Docker CLI e `MOSAIC_EVIDENCE_TRANSFORM_IMAGE` con riferimento completo a un'immagine privata/attendibile fissata da digest `@sha256:<64 hex>`; i tag mobili sono rifiutati e il comando usa `--pull=never`. Il digest deve essere ottenuto e approvato nella pipeline di rilascio, non calcolato dall'API.
- Il container viene eseguito con `--network=none`, root filesystem read-only, utente non-root UID/GID 65532, tutte le capability rimosse, `no-new-privileges`, limiti PID/memoria/swap/CPU, limiti file descriptor/file size e tmpfs temporaneo noexec/nosuid/nodev. L'input è montato read-only; solo la directory output è scrivibile.
- Il runner verifica il digest del sorgente, della configurazione canonica e dell'output; controlla la dimensione dell'output e non registra il derivato in caso di errore. L'endpoint `POST /api/v1/evidence/{evidence_id}/files/{source_file_id}/transform` richiede `evidence.upload`, verifica il file archiviato, esegue il runner, salva il derivato nello stesso backend storage e crea il record di lineage, evento di custodia e audit.
- Prima del commit del record `EvidenceFile`, l'endpoint rilegge dallo storage l'oggetto appena caricato e ricalcola SHA-256 e dimensione usando l'intento durevole. Per S3 la verifica usa esattamente il `VersionId` restituito dal `PUT`, non la versione corrente implicita della key; se la rilettura o il confronto falliscono, la transazione dei metadati viene annullata e l'intento resta disponibile per riconciliazione.
- La lineage del file sorgente viene validata prima di avviare il runner e la sessione DB viene esplicitamente sottoposta a rollback in caso di errore nella registrazione finale. Questo riduce i record parziali, ma non rende atomici database e object storage: gli oggetti orfani restano gestiti dal processo di riconciliazione controllata.
- La migration `0032_evidence_transform_execution_attestation` aggiunge `execution_attestation` e `runner_image_digest` ai record append-only. I record storici sono marcati `operator_declared_external_execution`; i report ora leggono l'attestazione persistita invece di etichettare ogni trasformazione come esterna.
- Esempio di configurazione JSON per l'endpoint: `{"tool_name":"mosaic.text_utf8_normalize","configuration":{"newline":"lf","strip_utf8_bom":true},"notes":"Normalizzazione UTF-8"}`.
- **Prerequisiti operativi:** buildare `backend/Dockerfile.evidence-transform-runner`, pubblicare l'immagine in un registry fidato, fissare il digest immutabile e configurare `MOSAIC_EVIDENCE_TRANSFORM_IMAGE` nel backend. Il Docker daemon è una dipendenza infrastrutturale privilegiata: l'API/worker deve essere l'unico soggetto autorizzato a usarlo; non montare il socket Docker in container applicativi accessibili a utenti o moduli.
- **Limiti residui:** l'adattatore non è ancora testato end-to-end con un Docker daemon reale né su storage S3/Filesystem in ambiente distribuito; il backend legge il sorgente in memoria entro il limite di 25 MiB. Il runner è una base di esecuzione per il solo strumento builtin, non un ambiente per plugin ostili o strumenti forensi di terze parti. L'attestazione dimostra la modalità dichiarata dal runner e i digest verificati, non una certificazione indipendente del sistema host o la riproducibilità universale.
- Aggiunti test per rifiuto di tag non fissati, allowlist e costruzione del comando Docker con controlli di isolamento/risorse; esito da confermare in CI. Il runner rifiuta configurazioni canoniche oltre 64 KiB; la directory output del bind mount è resa scrivibile esclusivamente per l'UID non-root del container. La pipeline backend include anche il build dell'immagine dedicata, oltre ai test e alle migrazioni.



### Ispezione contenuti degli oggetti orfani — 27/12/2026
- Il report di riconciliazione storage mantiene la modalità read-only: non elimina, sovrascrive, sposta o registra automaticamente oggetti.
- Il comando accetta l'opzione esplicita `--inspect-orphans`. Per ogni versione orfana leggibile calcola SHA-256 e dimensione in streaming, mantenendo separati digest calcolato e digest atteso.
- Poiché un oggetto orfano non ha un `EvidenceFile` di riferimento, non esiste un digest atteso attendibile nel database: il valore SHA-256 prodotto è un'impronta utile a confronti amministrativi successivi, non una verifica di autenticità o integrità storica.
- Le letture fallite e le differenze tra dimensione elencata e byte letti sono riportate come anomalie; non vengono eseguiti tentativi di riparazione o cancellazione.
- L'ispezione può richiedere tempo e traffico di lettura proporzionali alla dimensione degli oggetti orfani; per questo non è attivata automaticamente.
- Test unitari aggiunti per digest, dimensione discordante e provider non disponibile. L'esecuzione effettiva dei test resta da confermare in CI.



### Registro durevole delle scritture di trasformazione — 27/12/2026
- Prima di caricare il derivato, l'API registra e committa `evidence.storage_write_intents`: identificativi evidenza/sorgente/output, backend e storage key, SHA-256 e dimensione attesi, tool/versione/config digest, attestazione runner, digest immagine, attore e timestamp.
- La tabella è tenant-scoped con RLS FORCE, FK composite verso evidenza e file sorgente, vincoli di unicità e trigger append-only. Non contiene il contenuto del file né segreti.
- L'API esegue il commit dell'intento prima della scrittura dello storage e ripristina esplicitamente il contesto RLS transaction-local prima di proseguire. Se il caricamento o il commit finale falliscono, l'intento durevole rimane consultabile.
- Il reconciler associa gli oggetti orfani agli intenti tramite storage key. Con `--inspect-orphans` confronta anche SHA-256 e dimensione reali con i valori attesi; segnala separatamente intenti senza oggetto osservato.
- Un match è solo un candidato tecnico di riconciliazione: **nessun recupero automatico, inserimento di EvidenceFile, sovrascrittura o cancellazione** viene eseguito. L'adozione è demandata alla procedura amministrativa controllata descritta nella sezione seguente; per S3 l'operatore deve fornire il VersionId esatto.
- La nuova migrazione è `0033_evidence_storage_write_intents`; test unitari aggiunti per match, mismatch e intenti senza oggetto. Esecuzione CI ancora da confermare.



### Recupero amministrativo controllato degli oggetti orfani — 27/12/2026
- Endpoint di consultazione: `GET /api/v1/evidence/storage-write-intents/recovery-candidates` elenca in sola lettura gli intenti senza un EvidenceFile associato, filtrati per installazione, permesso sull'indagine e limite massimo di 100 risultati. Non esegue scansioni dello storage.
- Endpoint autenticato: `POST /api/v1/evidence/storage-write-intents/{intent_id}/recover`.
- Autorizzazione aggiuntiva: solo Owner attivo dell'installazione con MFA verificata; viene comunque applicata la normale autorizzazione `evidence.upload` sull'indagine associata.
- Richiede conferma esplicita `ADOPT_VERIFIED_ORPHAN`, motivazione operativa e, per S3, il VersionId esatto. Il filesystem accetta esclusivamente versione `null`.
- Il backend controlla che la storage key coincida esattamente con il percorso tenant/indagine/output atteso; verifica nuovamente il file sorgente; legge il candidato in streaming; interrompe la lettura oltre la dimensione prevista; ricalcola SHA-256 e dimensione e li confronta con l'intento immutabile.
- Se il contenuto non coincide, la versione manca, la versione S3 non è specificata, o il file è già registrato, il recupero viene rifiutato. Nessun byte viene scritto, sovrascritto o cancellato nello storage.
- In caso di verifica positiva, la stessa transazione DB registra il nuovo `EvidenceFile`, il collegamento `EvidenceTransformation`, un evento nella catena di custodia e un evento di accesso/audit. L'ID di output è quello già riservato nell'intento, quindi il recupero non crea un secondo derivato.
- Prima dell'adozione, il backend verifica anche l'identità esatta del solo tool attualmente supportato (`mosaic.text_utf8_normalize@1.0.0`), l'attestazione container, il digest dell'immagine e il digest della configurazione; intenti relativi a tool/versioni o attestazioni non supportati vengono rifiutati.
- Il recupero attesta che i byte osservati corrispondono al digest e alla dimensione previsti; non prova da solo la correttezza semantica della trasformazione né la veridicità della fonte.
- La sezione Evidence Vault del frontend espone la consultazione manuale dei candidati, la selezione del VersionId S3, la motivazione e una conferma esplicita prima della richiesta di adozione. La UI non tenta di mostrare o recuperare automaticamente oggetti.
- Test aggiunti per VersionId, oggetto mancante, digest errato, contenuto sovradimensionato e contratto/auth dell'endpoint. Esecuzione CI e integrazione reale con PostgreSQL/S3 restano da verificare.

### Verifica statica del grafo Alembic — 27/12/2026
- Aggiunto `backend/tests/test_migration_chain.py`: analizza gli assignment letterali `revision` e `down_revision` senza importare o eseguire le migrazioni.
- Il test controlla unicità degli identificativi, riferimenti ai parent esistenti, presenza di una sola radice e di una sola head, assenza di cicli e ordine lineare delle migrazioni `0031`–`0034`.
- Il controllo statico integra, ma non sostituisce, il passaggio CI `alembic upgrade head` su PostgreSQL 16 e i test d'integrazione successivi.
- Il workflow backend già prevede l'upgrade su PostgreSQL reale prima di `pytest`; l'esito per il commit corrente resta da confermare perché GitHub non ha ancora esposto run associati.
### Verifica tenant-isolation del ruolo reconciler e casi limite custody — 27/12/2026
- Il test PostgreSQL `backend/tests/test_reconciliation_role_integration.py` ora crea due tenant sintetici completi con organizzazione, owner, indagine, reperto, file originale e intento di scrittura.
- Il ruolo `mosaic_reconciler` deve vedere soltanto il file e l'intento appartenenti all'installazione impostata con `mosaic.installation_id`; senza contesto non vede righe. Il test controlla inoltre `NOBYPASSRLS`, RLS ENABLE/FORCE, policy tenant, permessi SELECT e assenza di INSERT/UPDATE/DELETE.
- Il teardown dei dati sintetici avviene con ruolo amministrativo CI; per i soli record temporanei viene disabilitato `session_replication_role` transaction-local, così da rimuovere i record protetti da trigger append-only senza alterare la configurazione persistente.
- I test della custody coprono anche radici multiple e cicli nei collegamenti, oltre a fork, eventi scollegati e hash duplicati.
- La run GitHub Actions associata alla revisione `a9a6ac6` è terminata con esito `failure`; i dettagli del job non sono stati resi disponibili (nessuno step riportato e log non recuperabile). Non è quindi possibile attribuire il fallimento a questi test né dichiarare superata la CI. La verifica resta aperta.


### Versioni S3 multiple per un intento di scrittura — 27/12/2026
- Il reconciler conta le versioni orfane osservate per ciascuna storage key prima di correlare gli intenti durevoli.
- Se più VersionId orfani condividono la stessa key, il report non etichetta nessuna versione come corrispondenza direttamente adottabile, anche quando ciascun contenuto presenta lo SHA-256 e la dimensione attesi: usa lo stato `multiple_versions_require_explicit_selection`.
- L'operatore deve scegliere esplicitamente il VersionId esatto; l'endpoint di recupero rilegge quella versione specifica e ripete la verifica SHA-256/dimensione prima di registrare il derivato. Non viene selezionata automaticamente la versione più recente.
- Aggiunto un test con due versioni S3 aventi gli stessi byte: entrambe restano candidate ambigue e nessuna attiva il recupero automatico.
- Il controllo non sostituisce la verifica sul provider reale né i test end-to-end con S3 versioning abilitato.


### Serializzazione tra trasformazione attiva e recupero manuale — 27/12/2026
- La finalizzazione della trasformazione acquisisce ora il lock della riga `storage_write_intents` prima del lock della riga `evidence`, nello stesso ordine usato dal recupero manuale.
- Prima di registrare il derivato, la richiesta originale ricontrolla sotto lock se l'output è già stato adottato. Se il recupero Owner ha completato per primo, la trasformazione termina con conflitto controllato invece di tentare un inserimento duplicato.
- Se la trasformazione ottiene per prima il lock, il recupero attende e poi trova l'output già registrato. Entrambi i percorsi mantengono la transazione DB per file, trasformazione, custody e audit.
- Aggiunto un test di contratto che controlla l'ordine dei lock e il controllo anti-duplicato.
- Il test non sostituisce una prova concorrente su PostgreSQL con due sessioni e fault injection; questa rimane una verifica end-to-end da eseguire nell'ambiente CI/integrazione.


### Verifica post-upload anche per i derivati manuali — 27/12/2026
- Il percorso di caricamento manuale di un derivato valida ora il ruolo del file sorgente e risolve esplicitamente il file originale di radice prima di creare la lineage; non usa più un identificatore non inizializzato.
- Dopo l'upload, l'API rilegge l'oggetto dallo storage usando il VersionId restituito dal provider (quando S3) e confronta SHA-256 e dimensione con i byte ricevuti. I metadati persistiti derivano dal contenuto riletto e verificato.
- La verifica è condivisa con il recupero degli intenti durevoli; filesystem rifiuta VersionId, S3 richiede un VersionId non nullo e ogni lettura è limitata alla versione esplicita.
- In caso di errore nella transazione DB, la sessione viene annullata e l'oggetto rimane intatto per la riconciliazione amministrativa; l'API non tenta cancellazioni compensative.
- Aggiunti test di contratto per lineage, lettura della versione S3 esatta, digest/dimensione e rollback. L'esecuzione effettiva dei test e la verifica end-to-end con provider S3 restano da confermare in CI/infrastruttura.


### Budget di lettura per l'ispezione degli oggetti orfani — 27/12/2026
- L'opzione amministrativa `--inspect-orphans` resta read-only, ma ora ha limiti espliciti per contenere costi, durata e volume di lettura: massimo 25 MiB per oggetto e 100 MiB complessivi per esecuzione.
- Gli oggetti che superano il limite dichiarato dall'inventario non vengono letti; se il flusso supera il limite durante la lettura, l'ispezione si interrompe senza pubblicare un digest parziale come se fosse completo.
- Il budget complessivo tiene conto anche dei byte già letti prima di errori provider. Gli oggetti successivi oltre budget sono segnalati come `inspection_budget_exceeded`; quelli oltre limite per oggetto come `inspection_limit_exceeded`.
- La correlazione con gli intenti conserva questi stati e non li confonde con una mancata corrispondenza di dimensione. Nessuno stato abilita il recupero automatico o modifica lo storage.
- Test aggiunti per limite per oggetto, budget aggregato, arresto su stream sovradimensionato e propagazione dello stato nella correlazione. I test sono stati aggiunti al repository, ma non risultano ancora esecuzioni GitHub Actions per questo aggiornamento.


### Pubblicazione filesystem atomica senza sovrascrittura — 27/12/2026
- Il provider filesystem non usa più `os.replace()` per pubblicare un oggetto, perché una ripetizione con la stessa storage key avrebbe potuto sostituire silenziosamente contenuto già presente.
- Il file temporaneo viene completato e sincronizzato, quindi pubblicato con creazione hard-link atomica (`os.link`): se il target esiste già, l'operazione fallisce con `FileExistsError` e non modifica il contenuto precedente.
- Dopo la pubblicazione, il provider sincronizza la directory su POSIX, rimuove lo staging e sincronizza nuovamente la directory. Se la rimozione dello staging fallisce, tenta di rimuovere soltanto il target creato da questa invocazione; nessun target preesistente viene toccato.
- La pubblicazione hard-link richiede che staging e target siano nello stesso filesystem; sono creati nella stessa directory. Se il filesystem non supporta hard-link, l'operazione fallisce in modo conservativo anziché ricadere su una sostituzione.
- Aggiunto un test che ripete un upload sulla stessa chiave e verifica che il file precedente resti identico, il nuovo staging resti disponibile e il temporaneo venga pulito.
- Restano da eseguire i test nel runner CI e una prova d'integrazione sul filesystem effettivamente usato in deployment; la semantica e il supporto hard-link dipendono dal filesystem/volume sottostante.


### Hardening dei confini di upload S3 e dei riferimenti VersionId — 27/12/2026
- Il provider S3 rifiuta ora VersionId assente, vuoto, composto da soli spazi o uguale a `null` (anche con maiuscole/minuscole e spazi esterni) quando il versioning è richiesto. Non elimina l'oggetto PUT: senza un riferimento esatto resta un candidato orfano da esaminare.
- Anche le letture puntuali `head_object` e `get_object` rifiutano VersionId vuoti o `null`, invece di accettare un identificatore ambiguo. L'assenza di VersionId resta ammessa solo per operazioni esplicitamente non puntuali, non per il recupero amministrativo.
- Se il PUT S3 riesce ma la rimozione dello staging fallisce, l'adapter conserva l'errore e non tenta alcun delete remoto. La versione restituita dal provider resta leggibile tramite VersionId; l'intento durevole, scritto prima del PUT, permette al reconciler di rilevare l'oggetto orfano.
- Se la risposta del PUT non contiene un VersionId utilizzabile, lo staging locale viene mantenuto e non viene creato un riferimento DB al file. Un eventuale oggetto remoto rimane intatto per la riconciliazione; nessun tentativo automatico di cancellazione o adozione viene effettuato.
- Test aggiunti per VersionId null/blank, letture esatte e fallimento simulato della pulizia dello staging dopo un PUT riuscito. I test sono stati aggiunti ma devono ancora essere eseguiti nel CI e su un provider S3 reale compatibile.



### Verifica del recupero S3 su VersionId esatto — 27/12/2026
- L'indice di provenienza esportato include ora anche `runner_image_digest` nell'arco `transformed_into`, oltre a tool/versione, digest configurazione, attestazione e write intent. Il test ZIP end-to-end verifica tutti questi riferimenti.
- L'iteratore interrompe ora anche le paginazioni che ripetono una coppia `KeyMarker`/`VersionIdMarker`, evitando loop infiniti o inventari bloccati su provider difettosi. Un test controlla il rifiuto dopo il rilevamento della coppia ripetuta.
- Estesi i test dell'inventario versioni S3: paginazione con `KeyMarker` e `VersionIdMarker`, inclusione esplicita dei delete marker e arresto fail-closed se il provider dichiara una pagina successiva senza marker validi.

- Aggiunto un test che usa l'adapter S3 e un provider sintetico versionato: scrive due contenuti differenti sulla stessa object key e conserva i rispettivi VersionId.
- Il test verifica che il recupero legga e validi i byte della versione indicata nell'intento, anche quando la versione più recente contiene byte differenti.
- Se viene selezionata la versione più recente al posto di quella attesa, il controllo SHA-256 rifiuta l'adozione con HTTP 409.
- Il test copre l'adapter e il verificatore del contenuto; non equivale ancora a un test end-to-end HTTP contro un bucket AWS/MinIO reale.

### Verifica della catena di custodia durante il replay idempotente — 27/12/2026
- Aggiunto un test d'integrazione del pacchetto ZIP che costruisce l'indice di provenienza, genera l'export e riapre `report.json`, `evidence-manifest.json` e `manifest.json`: verifica che attestazione container, digest immagine, write intent e arco `transformed_into` sopravvivano senza perdita o riscrittura.

- Corretto anche l'endpoint JSON `GET /api/v1/evidence/{id}/provenance`: non etichetta più tutte le trasformazioni come esecuzioni esterne. Esporta l'attestazione realmente registrata, il digest dell'immagine runner e il collegamento all'intento di scrittura; i record storici senza intento continuano a restituire `null` per `write_intent_id`.

- Aggiunto `backend/tests/test_evidence_concurrency_integration.py`, eseguito sul PostgreSQL 16 della CI: due thread contendono lo stesso `storage_write_intent`, acquisiscono il lock transazionale nello stesso ordine previsto dagli endpoint, e verificano che venga registrato un solo file derivato, una sola trasformazione collegata e un solo evento custody. Il test crea e rimuove dati sintetici in una transazione amministrativa isolata.
- Un test di contratto controlla inoltre che sia il recupero manuale sia la finalizzazione automatica acquisiscano prima il lock dell'intento e poi quello dell'evidenza. Il test concorrente esercita il protocollo DB, non invoca direttamente gli endpoint HTTP né esegue il container.

- Un replay non considera sufficiente la sola presenza di `EvidenceFile` e `EvidenceTransformation`: carica gli eventi custody dell'evidenza, ricostruisce l'ordine tramite `previous_hash` e verifica tutti gli hash della catena.
- Il replay richiede esattamente un evento `evidence_derivative_recovered` o `evidence_derivative_created` con lo stesso `write_intent_id` e `derivative_file_id`. Una catena non valida, un evento mancante o un riferimento ambiguo produce HTTP 409 e richiede revisione amministrativa; non viene aggiunto un evento compensativo che potrebbe mascherare una rottura.
- La trasformazione automatica ora registra il `write_intent_id` anche nei dettagli dell'evento custody, rendendo verificabile lo stesso legame del recupero manuale.
- Test aggiunti per catena valida, evento assente, intento non corrispondente e hash duplicato. La CI del 27/12/2026 non ha eseguito i job: i check risultano `failure` con `runner_id=0`, `runner_name` vuoto e `steps=[]`; questo segnala che non è stato assegnato un runner e non costituisce un risultato dei test. La verifica resta quindi da eseguire su un runner funzionante.

### Collegamento tra trasformazioni e intenti di scrittura; recupero idempotente — 27/12/2026
- Nuova migrazione `0034_evidence_transformation_write_intent_link`: `evidence_transformations.write_intent_id` collega in modo univoco una trasformazione al relativo intento durevole. La colonna è nullable per mantenere compatibilità con trasformazioni storiche/manuali precedenti.
- Sia la finalizzazione automatica del runner sia l'adozione amministrativa registrano il medesimo identificativo dell'intento nella trasformazione. Il collegamento consente di distinguere in modo esplicito l'operazione originaria da una registrazione estranea con file/output simili.
- Il recupero manuale è ora idempotente rispetto a una risposta HTTP persa dopo il commit: un nuovo tentativo ritrova file e trasformazione associati allo stesso intento, confronta scope, sorgente, storage key, VersionId, digest, dimensione e metadati del tool, quindi rilegge e verifica i byte della versione esatta prima di restituire il risultato già adottato. Il replay restituisce HTTP 200, mentre una nuova adozione restituisce HTTP 201.
- Se esiste soltanto uno dei due record, o i metadati non corrispondono, il recupero si interrompe con conflitto e richiede revisione amministrativa. Non crea un secondo derivato, non aggiunge una seconda trasformazione e non modifica lo storage.
- La relazione è protetta da FK e vincolo UNIQUE: un intento può essere collegato al massimo a una trasformazione. I test statici verificano mapping, migrazione, linkage in entrambi i percorsi e contratto di replay idempotente.
- L'export investigativo e il provenance index espongono il riferimento all'intento sulla trasformazione, così il collegamento resta consultabile anche dopo esportazione e ricostruzione della genealogia.
- I test sono stati aggiunti ma non ancora eseguiti in un ambiente PostgreSQL/CI; la concorrenza reale, il crash recovery e la verifica su provider S3 restano da validare end-to-end.

### Hardening manifest backup PostgreSQL — 27/12/2026
- Il verificatore valida schema e tipi del manifest, UUID installazione, timestamp timezone-aware, nome artefatto, dimensione positiva e SHA-256 lowercase a 64 caratteri prima del confronto dei byte.
- Il nome del dump deve coincidere con quello dichiarato; firme non supportate sono rifiutate esplicitamente, non ignorate né presentate come verificate.
- La creazione rifiuta output symlink e sovrascrittura del dump, usa un temporaneo esclusivo nella stessa directory con permessi restrittivi, fsync e replace atomico; i temporanei sono rimossi in caso di errore.
- Test aggiunti per digest malformato, nome artefatto diverso, symlink/overwrite, JSON atomico e metadati firma non autenticabili. Esecuzione locale/CI da confermare: i runner GitHub osservati non hanno ricevuto job (runner_id=0, steps vuoti).
- Limite invariato: manifest non firmato, nessun restore reale o verifica di completezza DB/storage; la prova end-to-end di disaster recovery resta aperta.

### Hardening gate post-restore — 27/12/2026
- Il parser dello snapshot indipendente rifiuta symlink e percorsi non regolari, file oltre 10 MiB, record non-oggetto, ID duplicati nel deletion registry o nei legal hold, target type/stati non validi e UUID non validi.
- Restano obbligatori timestamp timezone-aware, corrispondenza installation ID e confronto di identità/stato. Il gate rimane read-only e non autorizza mai il cutover automatico.
- Test aggiunti per ID duplicati nelle due raccolte e superamento del limite dimensionale. Test CI non verificabili finché i runner non eseguono i job.
