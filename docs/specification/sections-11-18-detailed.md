# MOSAIC — Specifica funzionale e tecnica dettagliata (sezioni 11–18)

**Fonte:** Specifica tecnica MOSAIC v1.0, 03/12/2026.  
**Stato:** decomposizione tecnica F0; non equivale a codice o test eseguiti.

## 11. Database e convenzioni approvate

### 11.1 Architettura DB

Un database PostgreSQL con 12 schemi logici: `identity`, `organizations`, `investigations`, `osint`, `evidence`, `graph`, `security`, `classification`, `audit`, `reporting`, `commercial`, `operations`.

SaaS usa PostgreSQL condiviso con isolamento rigoroso; Dedicated un DB dedicato al cliente; Self-hosted un DB autonomo. Modello logico e migrazioni comuni. Nessun accesso DB diretto da client Windows o worker.

### 11.2 Convenzioni

- PK UUIDv7; UUID non riutilizzabili.
- `TIMESTAMPTZ` UTC.
- snake_case; tabelle plurali; FK con suffisso `_id`.
- `created_at` e `updated_at` dove appropriato.
- `deleted_at` solo per entità in cui cancellazione logica è coerente con retention e audit.
- `version` o meccanismo equivalente per versionamento.
- JSONB solo per strutture flessibili validate da schema.
- Vincoli DB e validazione applicativa entrambi necessari.
- Tenant scope preservato anche nelle relazioni.

### 11.3 Requisiti

- **MOSAIC-S11-R01:** tutte le tabelle di dominio appartengono a uno schema proprietario documentato.
- **MOSAIC-S11-R02:** ogni relazione tenant-scoped impedisce FK verso record di tenant/installazione incompatibili.
- **MOSAIC-S11-R03:** ruoli applicativi runtime non sono owner delle tabelle e non possono bypassare RLS.
- **MOSAIC-S11-R04:** RLS abilitata sulle tabelle pertinenti; FORCE RLS dove appropriato.
- **MOSAIC-S11-R05:** contesto tenant impostato in modo autenticato e transazionale; mai fidarsi di un tenant_id arbitrario dal client.
- **MOSAIC-S11-R06:** query, join, viste, funzioni e background jobs rispettano lo stesso scope.
- **MOSAIC-S11-R07:** migrazioni versionate, ripetibili, verificabili e reversibili ove possibile.
- **MOSAIC-S11-R08:** migrazione SQLite → PostgreSQL include mapping, backup, conteggi, checksum/verifiche e rollback; non migrare dati reali senza piano approvato.
- **MOSAIC-S11-R09:** nessuna credenziale DB è inclusa nel client o distribuita ai worker.
- **MOSAIC-S11-R10:** test cross-tenant includono query dirette, relazioni, cache, export, indici e job asincroni.

### 11.4 Criteri di accettazione

- Test con due tenant non consente lettura/scrittura incrociata neppure con ID noti.
- Il ruolo applicativo non può disabilitare RLS o assumere ruolo owner.
- Migrazioni si applicano su DB vuoto e su versione precedente supportata.
- Rollback o procedura compensativa è documentata e provata in ambiente di test.

**Stato:** schemi e convenzioni APPROVATI; dettagli tecnici di tabelle e migrazioni da consolidare. **Milestone:** F1.

---

## 12. Stato della progettazione database

### 12.1 Decisioni approvate

La specifica indica DB-02…DB-70 come decisioni di disegno approvate: proprietà entità per indagine; separazione evidenze/acquisizioni/file; deduplica fisica trasparente; originali/derivati; custody; annotazioni/validazioni; graph/resolution; cataloghi estendibili; attributi tipizzati; relazioni temporali; PostGIS; PostgreSQL autorevole; ricerca autorizzata; lifecycle; export strutturato; API versionate; Outbox/Inbox; idempotenza; consistenza; cache; cursori; indici; vincoli; migrazioni; monitoraggio; RLS; ruoli DB; Vault; cifratura; TLS/mTLS; pooling; backup/HA/PITR; partizionamento/DR; gerarchie, membership, ruoli, inviti, deleghe, supervisione, eventi e trasferimenti tra deployment.

Il dettaglio puntuale dei singoli DB-02…DB-70 va mantenuto nel registro di progettazione completo; questa decomposizione non inventa il testo mancante di ogni singola decisione.

### 12.2 P-01, P-02, P-03, P-04

- **P-01:** 12 schemi logici approvati.
- **P-02:** convenzioni PostgreSQL approvate.
- **P-03:** identity approvato funzionalmente. Entità preliminari: users, user_emails, auth_identities, user_credentials, user_mfa_methods, user_sessions, user_recovery_events, external_identity_links. Dettagli fisici da consolidare.
- **P-04:** organizations approvato funzionalmente per gerarchie, unità, gruppi, membership, ruoli, inviti, deleghe, supervisori, eventi e ownership. Bozza DDL iniziale di 28 tabelle NON approvata e NON collaudata.
- **P-04M/N:** consolidamento obbligatorio: ordine dipendenze, vincoli composti, scope tipizzati, RLS, contesto tenant sicuro, gerarchia transazionale, append-only, trasferimento ownership e test.

### 12.3 Requisiti

- **MOSAIC-S12-R01:** ogni aggregato ha ownership, tenant scope, lifecycle e invarianti documentati.
- **MOSAIC-S12-R02:** i vincoli composti garantiscono che le relazioni appartengano allo stesso scope autorizzato.
- **MOSAIC-S12-R03:** gerarchie organizzative impediscono cicli e aggiornamenti parziali.
- **MOSAIC-S12-R04:** trasferimento ownership è atomico e lascia evento append-only.
- **MOSAIC-S12-R05:** cataloghi estendibili usano identificatori stabili e versioni, senza valori arbitrari non validati.
- **MOSAIC-S12-R06:** eventi di audit/custody non sono modificabili o eliminabili dal ruolo applicativo ordinario.
- **MOSAIC-S12-R07:** ogni migrazione ha precondizioni, postcondizioni, strategia rollback/forward-fix e test.
- **MOSAIC-S12-R08:** nessun DDL illustrativo viene promosso a migrazione eseguibile senza revisione e test.

### 12.4 Criteri di accettazione

- Schema creato da zero in CI e testato.
- Constraint di scope impedisce FK cross-tenant.
- Gerarchia invalida/ciclica viene rifiutata atomicamente.
- Eventi append-only non possono essere aggiornati/cancellati dal ruolo applicativo.
- Migrazioni e downgrade/forward recovery sono verificati.

**Milestone:** F1 e successive. **Nota:** la lista DB-02…DB-70 richiede tracciamento individuale nel successivo catalogo DB-ADR, senza attribuire dettagli non presenti nella specifica.

---

## 13. API e comunicazione — PROPOSTA TECNICA

### 13.1 Contratto esterno proposto

REST JSON su HTTPS; prefisso esterno `/api/v1`; API interne `/internal/v1`; OpenAPI come contratto. Framework e broker restano aperti.

### 13.2 Convenzioni proposte

- UUID negli identificatori.
- Timestamp ISO 8601 UTC.
- Schema request/response validati.
- Error model coerente con codice stabile, messaggio non sensibile, correlation_id e dettagli ammessi.
- Paginazione a cursore con limiti.
- Idempotency key per operazioni critiche.
- Correlation_id e causation_id per tracciamento.
- API worker separate con identità macchina e scope limitato.

### 13.3 Requisiti

- **MOSAIC-S13-R01:** ogni endpoint è versionato e documentato OpenAPI.
- **MOSAIC-S13-R02:** endpoint protetto esegue autenticazione, PEP e controlli di classificazione lato server.
- **MOSAIC-S13-R03:** validazione input rigorosa; payload sconosciuti o non validi rifiutati senza stack trace.
- **MOSAIC-S13-R04:** errori non rivelano segreti, query, path interni o esistenza di risorse non autorizzate.
- **MOSAIC-S13-R05:** paginazione ha limiti server-side e cursori legati al contesto di autorizzazione.
- **MOSAIC-S13-R06:** operazioni idempotenti usano chiave e scope; riutilizzo con payload differente viene rifiutato.
- **MOSAIC-S13-R07:** API interne non sono esposte come API pubbliche e richiedono identità/permessi propri.
- **MOSAIC-S13-R08:** comunicazione asincrona usa Outbox/Inbox, retry controllati, deduplica, DLQ e riconciliazione.
- **MOSAIC-S13-R09:** indeterminate del PDP non è allow.
- **MOSAIC-S13-R10:** compatibilità e deprecazione API sono versionate e documentate.

### 13.4 Broker e stack

FastAPI/Pydantic è proposta iniziale, non scelta irrevocabile. NATS e RabbitMQ devono essere confrontati su persistenza, delivery, ordering, DLQ, operatività, osservabilità e requisiti di deployment. Redis non viene assunto come unico broker durevole.

### 13.5 Criteri di accettazione

- OpenAPI generata e validata in CI.
- Test contract per endpoint e versioni.
- Retry duplicato non duplica effetti.
- Worker non può invocare API utente o operazioni fuori scope.
- Errore PDP/DB produce comportamento sicuro e audit coerente.

**Stato:** PROPOSTA. **Decisione richiesta prima del rilascio del contratto API stabile.**

---

## 14. Client Windows — PROPOSTA TECNICA

### 14.1 Architettura

Applicazione desktop Windows, API HTTPS, autenticazione moderna, secure storage token, aggiornamenti firmati. Nessun accesso DB diretto. .NET 8/LTS supportata con WPF o WinUI 3 è proposta da valutare.

### 14.2 Aree UI

Login e sessioni; dashboard; workspace; organizzazioni/team; indagini; catalogo moduli; configurazione analisi; monitor job; risultati; graph; evidenze; documenti; report; condivisioni; audit autorizzato; amministrazione; impostazioni.

### 14.3 Requisiti

- **MOSAIC-S14-R01:** client consuma solo API pubbliche versionate.
- **MOSAIC-S14-R02:** token e refresh token non sono memorizzati in chiaro; usare archivio credenziali supportato dal sistema operativo.
- **MOSAIC-S14-R03:** aggiornamenti sono autenticati/verificati con firma e canale sicuro.
- **MOSAIC-S14-R04:** UI nasconde o disabilita azioni non autorizzate, ma backend ripete sempre i controlli.
- **MOSAIC-S14-R05:** classificazione, provenienza, stato verifica, attendibilità e permessi sono visibili vicino al dato.
- **MOSAIC-S14-R06:** stato job, errori, retry e cancellazione sono rappresentati chiaramente.
- **MOSAIC-S14-R07:** il client non conserva copie locali oltre policy; cache locale è protetta, limitata e revocabile dove tecnicamente possibile.
- **MOSAIC-S14-R08:** logout e revoca sessione rimuovono token locali e bloccano nuove richieste.
- **MOSAIC-S14-R09:** UI supporta accessibilità, navigazione coerente e gestione errori.
- **MOSAIC-S14-R10:** scelta WPF/WinUI 3 e versione minima Windows resta APERTA fino a prototipo e verifica distribuzione.

### 14.4 Criteri di accettazione

- Client non contiene stringhe di connessione DB o credenziali servizio.
- Manipolazione UI non consente azioni vietate.
- Token non appare in log, crash report o file di configurazione leggibili.
- Aggiornamento non firmato viene rifiutato.
- UI non marca come verificato un risultato automatico non revisionato.

**Stato:** PROPOSTA. **Milestone:** prototipo UX F0; client Windows secondo decisione successiva.

---

## 15. Sicurezza, audit e forensics

### 15.1 Tre registri distinti

1. Security Audit: autenticazione, permessi, policy, sessioni, amministrazione.
2. Operational Logs: servizi, errori, code, worker, prestazioni e diagnostica.
3. Investigation Activity: eventi relativi a indagini, fonti, evidenze, analisi e report.

### 15.2 Schema evento minimo

`event_id`, timestamp UTC, actor_id/type, organization_id, investigation_id, action, resource_type/id, result, reason, source, correlation_id, IP quando giustificato, policy_version; before/after dove appropriato. Mai password, token, segreti, chiavi o contenuti sensibili non necessari.

### 15.3 Requisiti

- **MOSAIC-S15-R01:** eventi di successo, fallimento e diniego sono registrati per le operazioni sensibili.
- **MOSAIC-S15-R02:** ogni accesso backend che restituisce dati produce evento resource_accessed, anche da cache server.
- **MOSAIC-S15-R03:** resource_viewed è un segnale client distinto e non prova lettura umana.
- **MOSAIC-S15-R04:** cache client senza nuova richiesta non genera un falso evento di accesso backend.
- **MOSAIC-S15-R05:** aggregazione non sostituisce eventi individuali richiesti.
- **MOSAIC-S15-R06:** audit archive è separato, append-only, con scrittura limitata e copie indipendenti.
- **MOSAIC-S15-R07:** integrità usa hash chaining, checkpoint firmati e verifica automatica.
- **MOSAIC-S15-R08:** ancoraggio indipendente usa Merkle proof e TSA RFC 3161; invia solo hash, non contenuti.
- **MOSAIC-S15-R09:** attestazione completa solo quando entrambe le prove sono validate; non attesta veridicità o completezza degli eventi.
- **MOSAIC-S15-R10:** ruoli Audit Viewer, Security Auditor, Audit Administrator, Integrity Verifier ed Emergency Custodian hanno separazione e incompatibilità definite.
- **MOSAIC-S15-R11:** nessun ruolo può cancellare silenziosamente eventi o riscrivere prove retroattivamente.
- **MOSAIC-S15-R12:** checkpoint ogni 5 minuti o 10.000 nuovi eventi, la condizione che si verifica prima, solo se vi sono nuovi eventi.
- **MOSAIC-S15-R13:** obiettivo attestazione completa 10 minuti è obiettivo, non garanzia.
- **MOSAIC-S15-R14:** se audit locale non è durevole, operazioni che richiedono registrazione obbligatoria vengono bloccate.

### 15.4 Criteri di accettazione

- Tentativo di modifica/cancellazione audit è negato e registrato.
- Verificatore indipendente rileva modifica, omissione o rottura della catena secondo modello di minaccia.
- Ruoli incompatibili non possono essere assegnati/attivati insieme se policy lo vieta.
- Indisponibilità audit blocca selettivamente le operazioni critiche.
- I checkpoint sono generati solo in presenza di nuovi eventi e rispettano il criterio configurato.

**Dipendenze:** tutte le aree sensibili; **Milestone:** F6, audit eventi progressivo da F1.

---

## 16. Retention, privacy, cifratura e disaster recovery

### 16.1 Retention

Gerarchia: installazione → organizzazione → indagine → categoria/risorsa. Restrizioni superiori prevalgono. Periodi numerici non approvati. Decorrenza definita dalla policy e non azzerata da migrazioni/restore. Legal hold sospende cancellazione ordinaria.

### 16.2 Requisiti retention

- **MOSAIC-S16-R01:** ogni categoria dati ha policy di conservazione applicabile.
- **MOSAIC-S16-R02:** risoluzione conflitti applica la regola più restrittiva.
- **MOSAIC-S16-R03:** legal hold impedisce cancellazione ordinaria e registra autorità, ambito e durata.
- **MOSAIC-S16-R04:** lifecycle verifica policy, legal hold, dipendenze e integrità prima di cancellare/anonimizzare/archiviare.
- **MOSAIC-S16-R05:** Deletion Registry indipendente dai backup traccia cancellazioni pendenti/eseguite.
- **MOSAIC-S16-R06:** restore riapplica cancellazioni pendenti prima che i dati siano esposti.
- **MOSAIC-S16-R07:** non dichiarare cancellazione completa se copie recuperabili non sono state trattate.

### 16.3 Backup e DR

- **MOSAIC-S16-R08:** backup locali per ripristino rapido e copie remote separate/immutabili anti-ransomware.
- **MOSAIC-S16-R09:** credenziali backup separate, MFA e least privilege.
- **MOSAIC-S16-R10:** verificare integrità e recuperabilità con restore periodici documentati.
- **MOSAIC-S16-R11:** coerenza di DB, object storage, audit, chiavi e messaggistica deve essere gestita nel piano di recovery.
- **MOSAIC-S16-R12:** RPO/RTO numerici restano APERTI e devono essere definiti per servizio/categoria.

### 16.4 Cifratura e chiavi

Proposta: envelope encryption KEK/DEK, KMS/HSM, rotazione, revoca, distruzione e recovery. Profili SaaS, Dedicated, Self-hosted e BYOK secondo specifica. Granularità chiavi da definire. Cancellazione crittografica solo dopo trattamento di tutte le copie e chiavi pertinenti.

Profili algoritmici indicati nella specifica sono proposte tecniche da verificare: AES-256-GCM, SHA-256/SHA-384, Ed25519, X25519, HKDF-SHA-256, Argon2id, HMAC-SHA-256, TLS 1.3, AES-256-KW/KMS e CSPRNG. Necessari controllo librerie, interoperabilità, versionamento e piano post-quantum.

### 16.5 Criteri di accettazione

- Restore completo prova DB + oggetti + audit + chiavi + outbox/inbox.
- Restore non rende accessibili record con cancellazione pendente.
- Rotazione/revoca chiavi verificata senza esporre materiale segreto.
- Legal hold blocca lifecycle.
- RPO/RTO non dichiarati finché non misurati e approvati.

**Milestone:** F6; progettazione in F0/F1.

---

## 17. Moduli, fonti e policy d'uso

### 17.1 Manifest modulo

Ogni modulo dichiara: ID, nome, versione, categoria, fonti, parametri, permessi richiesti, classificazione massima/minima gestibile, worker compatibili, limiti, timeout, schema output, dipendenze, licenze e condizioni d'uso.

### 17.2 Requisiti

- **MOSAIC-S17-R01:** manifest versionato e validato prima della registrazione.
- **MOSAIC-S17-R02:** permessi richiesti sono espliciti e soggetti a policy; il modulo non può concedersi privilegi.
- **MOSAIC-S17-R03:** scheduler verifica compatibilità worker, installazione, versione, classificazione e regione.
- **MOSAIC-S17-R04:** rate limit, backoff, timeout e limiti risorse sono obbligatori.
- **MOSAIC-S17-R05:** User-Agent identificativo quando appropriato e conforme alle condizioni della fonte.
- **MOSAIC-S17-R06:** errori, blocchi, limitazioni e risultati parziali sono riportati senza simulare successo.
- **MOSAIC-S17-R07:** rispettare termini, policy, autorizzazioni e limiti delle fonti.
- **MOSAIC-S17-R08:** niente bypass autenticazione, accesso abusivo, malware, persistenza o esfiltrazione.
- **MOSAIC-S17-R09:** output registra fonte, timestamp, metodo, modulo/versione, parametri non segreti e provenienza.
- **MOSAIC-S17-R10:** dato grezzo, interpretazione e correlazione restano separati.
- **MOSAIC-S17-R11:** segreti delle fonti gestiti da secret manager e scoped al job.
- **MOSAIC-S17-R12:** modulo revocato o vulnerabile non può essere schedulato.

### 17.3 Primo modulo

Il primo modulo operativo dovrà essere innocuo, non invasivo e rivolto a una fonte/fixture autorizzata o sintetica. Nessuna raccolta reale viene avviata senza approvazione e verifica termini/policy.

### 17.4 Criteri di accettazione

- Manifest invalido o firma/versione incompatibile viene rifiutato.
- Worker non compatibile non riceve job.
- Rate limit e timeout sono verificati con fixture.
- Output contiene provenance completa.
- Revoca modulo impedisce nuove esecuzioni.

**Milestone:** F3 e F6.

---

## 18. Reporting, ricerca e integrazioni

### 18.1 Reporting ed export

Formati previsti: PDF/DOCX; CSV/XLSX/JSON e pacchetto strutturato. Ogni export include manifest con hash, provenienza, relazioni, classificazione, versioni e limiti.

### 18.2 Requisiti reporting

- **MOSAIC-S18-R01:** generazione report richiede permesso specifico e verifica classificazione.
- **MOSAIC-S18-R02:** export può richiedere approvazione aggiuntiva in base a policy/SoD.
- **MOSAIC-S18-R03:** manifest identifica contenuti inclusi, esclusioni, versione, hash, provenienza e classificazione.
- **MOSAIC-S18-R04:** report conserva riferimenti a evidenze e distingue fatti, interpretazioni e opinioni.
- **MOSAIC-S18-R05:** export non abbassa automaticamente classificazione.
- **MOSAIC-S18-R06:** download e consegna sono auditati.
- **MOSAIC-S18-R07:** export asincrono rivaluta permessi e revoche prima della consegna.

### 18.3 Ricerca

Full-text, filtri strutturati, semantica/similarità e ricerca geografica tramite PostGIS.

- **MOSAIC-S18-R08:** autorizzazioni applicate prima di restituire risultati e snippet.
- **MOSAIC-S18-R09:** indici non costituiscono fonte autoritativa e rispettano tenant/classificazione.
- **MOSAIC-S18-R10:** cache dei risultati include scope/policy/versione necessari a evitare riuso cross-tenant.
- **MOSAIC-S18-R11:** ricerca semantica non espone contenuti a modelli/provider non autorizzati.
- **MOSAIC-S18-R12:** filtri e cursori non permettono inferenza su risorse non accessibili.

### 18.4 Integrazioni

Adapter sostituibili per OIDC/SAML/SCIM, storage S3-compatible, KMS e TSA. Segreti in Vault/secret manager; mai in codice, repository o log.

- **MOSAIC-S18-R13:** ogni integrazione dichiara scope, dati trasferiti, segreti, provider e versione.
- **MOSAIC-S18-R14:** credenziali sono segregate per installazione/tenant/servizio secondo policy.
- **MOSAIC-S18-R15:** errori provider non degradano in accesso non autorizzato o perdita silenziosa.
- **MOSAIC-S18-R16:** adapter può essere sostituito senza cambiare i domini di business.

### 18.5 Criteri di accettazione

- Export non contiene record non autorizzati anche se richiesto con ID noto.
- Revoca prima della consegna blocca export asincrono.
- Ricerca, snippet, conteggi e suggerimenti rispettano gli stessi permessi.
- Segreti assenti da repository e log.
- Manifest e hash consentono verifica integrità del pacchetto esportato.

**Dipendenze:** 4, 6, 8–10, 13, 15–17. **Milestone:** F4–F6.
