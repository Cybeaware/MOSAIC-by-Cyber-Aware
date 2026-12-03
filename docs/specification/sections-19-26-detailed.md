# MOSAIC — Specifica funzionale e tecnica dettagliata (sezioni 19–26)

**Fonte:** Specifica tecnica MOSAIC v1.0, 03/12/2026.  
**Stato:** decomposizione tecnica F0. Non attesta implementazione, validazione o rilascio.

## 19. Commerciale e licenze — PROPOSTA

### 19.1 Piani proposti

- Individual
- Professional
- Business
- Enterprise Dedicated
- Self-hosted

I nomi e la struttura dei piani sono proposte, non offerta commerciale approvata.

### 19.2 Requisiti

- **MOSAIC-S19-R01:** entitlement e quote vengono valutati server-side.
- **MOSAIC-S19-R02:** licenze possono essere associate a installazione, organizzazione, utenti, moduli, capacità e utilizzo.
- **MOSAIC-S19-R03:** i moduli non contengono logiche di piano hard-coded; interrogano un servizio entitlement.
- **MOSAIC-S19-R04:** limiti e consumo sono visibili agli amministratori autorizzati.
- **MOSAIC-S19-R05:** superamento quota ha comportamento esplicito e non deve perdere silenziosamente dati/job.
- **MOSAIC-S19-R06:** stato licenza, scadenza e rinnovo sono auditati.
- **MOSAIC-S19-R07:** licenza commerciale non concede permessi investigativi o di sicurezza.
- **MOSAIC-S19-R08:** modalità offline/grace period, attivazione, trasferimento licenza e telemetria restano APERTI fino a decisione commerciale/legale.

### 19.3 Questioni aperte

Prezzi, soglie, trial, fatturazione, rinnovi, supporto, condizioni contrattuali, gestione imposte, rimborsi e requisiti legali. Non implementare addebiti o termini vincolanti senza approvazione.

### 19.4 Criteri di accettazione

- Disabilitare entitlement impedisce nuove operazioni soggette al piano ma preserva accesso controllato ai dati e alle funzioni necessarie alla loro esportazione/gestione secondo contratto.
- Cambio piano non bypassa policy di autorizzazione.
- Quote concorrenti sono aggiornate in modo consistente e non si aggirano con chiamate API dirette.

**Stato:** PROPOSTA. **Milestone:** F7, progettazione in F5–F6.

---

## 20. Operazioni, deployment e aggiornamenti

### 20.1 Ambienti

Development, Integration, Staging, Security/DR Lab, Production. Dati sintetici o autorizzati negli ambienti non produttivi; segreti e accessi separati.

### 20.2 Requisiti

- **MOSAIC-S20-R01:** configurazioni e segreti sono separati per ambiente.
- **MOSAIC-S20-R02:** ambienti non produttivi non possono accedere per default a dati/servizi produzione.
- **MOSAIC-S20-R03:** deployment ripetibile, versionato e documentato.
- **MOSAIC-S20-R04:** containerizzazione dove appropriata; orchestrazione iniziale semplice; Kubernetes solo se giustificato da scala/operazioni.
- **MOSAIC-S20-R05:** aggiornamenti applicativi e worker sono autenticati e firmati.
- **MOSAIC-S20-R06:** versioni API, schema DB e worker hanno matrice di compatibilità.
- **MOSAIC-S20-R07:** migrazioni seguono strategia expand/contract e non rompono worker/client compatibili.
- **MOSAIC-S20-R08:** backup verificato prima di upgrade rischiosi.
- **MOSAIC-S20-R09:** rollback o forward-fix è definito prima del rilascio.
- **MOSAIC-S20-R10:** worker dichiara versione e capability; worker incompatibile non riceve job.
- **MOSAIC-S20-R11:** monitoraggio copre servizi, code, errori, performance, spazio, DB, storage, cache, worker, audit e integrità.
- **MOSAIC-S20-R12:** self-hosted dispone di installer, prerequisiti, backup/restore, update e diagnostica documentati.
- **MOSAIC-S20-R13:** SaaS mantiene gestione centrale e alta disponibilità secondo SLO da approvare.
- **MOSAIC-S20-R14:** Dedicated documenta isolamento e responsabilità operative contrattuali.

### 20.3 Criteri di accettazione

- Pipeline build/test ripetibile.
- Immagini e pacchetti sono identificabili per versione e provenienza.
- Update non firmato o incompatibile viene rifiutato.
- Restore pre-upgrade è provato in ambiente controllato.
- Health e metriche non espongono segreti o contenuti sensibili.
- Rollback è testato e i limiti documentati.

**Milestone:** F1–F7.

---

## 21. Piano di validazione V-01…V-10 — APPROVATO, NON ESEGUITO

Il piano è requisito di validazione; i target non costituiscono risultati già raggiunti. Ogni prova deve indicare versione, ambiente, configurazione, dataset, comandi, output, esito, limiti e responsabile.

### V-01 — Calibrazione statistica

Dataset indipendenti train/validation/test. Misurare precision, recall, F1, FP/FN, confusion matrix, ECE e Brier. Target iniziali: recall almeno 99% per categorie ad alta sensibilità, zero falsi negativi critici nel test definito, ECE <= 0,05. Definire categorie, soglia e metodologia prima del test.

### V-02 — Benchmark e licenze

Valutare uso commerciale, attribuzione, redistribuzione, modelli derivati e hardware. Profili indicativi: Entry 16 GB, Standard 24–32 GB, Enterprise 48–80 GB+ VRAM. Non sono requisiti minimi definitivi senza benchmark.

### V-03 — Multilingua

Lingue: IT, EN, FR, DE, ES, PT, NL, PL, RU, cinese semplificato, arabo, giapponese. Misurare recall per lingua/categoria; target scostamento <=5 punti percentuali su categorie comparabili.

### V-04 — Privacy e sicurezza AI

Verificare minimizzazione, isolamento, residenza, retention, prompt injection, esfiltrazione, input malevoli, output non autorizzati, provider compromesso e DoS.

### V-05 — Crittografia e KMS/HSM

Verificare cifratura, firme, rotazione, revoca, distruzione, recovery, BYOK, isolamento tenant e piano post-quantum.

### V-06 — Carico e propagazione

Test 10, 100 e 1000 utenti concorrenti. Misurare throughput, p50/p95/p99, risorse, code, cache e propagazione revoche. Non dichiarare SLO prima di benchmark e approvazione.

### V-07 — Retry, idempotenza e DLQ

Simulare duplicati, messaggi fuori sequenza, worker offline, timeout, crash e transazioni parziali. Verificare assenza di effetti duplicati non gestiti, riconciliazione e tracciabilità.

### V-08 — Fail-closed

Indisponibilità di Classification Service, PDP, DB, code, AI, KMS/HSM, storage, audit, TSA, orchestrator, worker e auth. Verificare blocco selettivo e assenza di fail-open.

### V-09 — Copie, revoche e notifiche

Verificare storage, repliche, backup, cache, device, link, report e condivisioni. Revoca/cancellazione deve propagarsi secondo policy e lasciare evidenza.

### V-10 — Coerenza e DR

Verificare coerenza DB, storage, audit, chiavi, outbox/inbox, organizzazioni, indagini e installazione. Almeno un restore completo prima del rilascio.

### Requisiti trasversali

- **MOSAIC-S21-R01:** ogni test ha piano, ambiente controllato, dataset e criteri predefiniti.
- **MOSAIC-S21-R02:** Critical/High bloccano rilascio.
- **MOSAIC-S21-R03:** Medium richiede correzione o waiver formale; Low è pianificato.
- **MOSAIC-S21-R04:** risultati negativi e limitazioni sono registrati, non nascosti.
- **MOSAIC-S21-R05:** test non eseguito è marcato NOT RUN, mai PASS.
- **MOSAIC-S21-R06:** RPO/RTO numerici restano aperti fino ad approvazione e prova.

**Stato:** piano APPROVATO; test NON ESEGUITI.

---

## 22. Stack proposto e fasi implementative

### 22.1 Stack proposto

Python/FastAPI; PostgreSQL/PostGIS; storage S3-compatible; client Windows .NET (WPF/WinUI 3 da valutare); worker Linux in container; OpenAPI; broker NATS/RabbitMQ da benchmark; Redis solo cache; OpenTelemetry; Vault/KMS.

Tutti questi elementi, salvo i requisiti già approvati separatamente, restano proposte e devono essere confermati con ADR e prove.

### 22.2 Fasi e deliverable

| Fase | Contenuto | Deliverable minimo |
|---|---|---|
| F0 | Requisiti, threat model, UX prototype, architettura | Inventario, ADR, modello dati, threat model, piano milestone |
| F1 | CI/CD, identity, organizations, security, DB migrations | PostgreSQL, migrazioni, auth, membership, tenant context, test RLS |
| F2 | Investigations, authorization, classification | Ownership, ruoli, PDP/PEP, classificazione, test revoca |
| F3 | Worker manager, registry moduli, orchestrator, primo modulo consentito | Identità worker, job, idempotenza, output provenance |
| F4 | Evidence, provenance, graph, search | Originali/derivati, custody, graph, query autorizzate |
| F5 | AI assistita, reporting, collaboration | Human review, report/export, condivisione controllata |
| F6 | Audit forense, retention, backup/DR, hardening | Archivio audit, checkpoint, KMS, restore, test V-01…V-10 |
| F7 | Beta, test, pilot, rilascio commerciale | Pacchetti, documentazione, approvazioni e supporto |

### 22.3 Requisiti

- **MOSAIC-S22-R01:** ogni fase ha criteri di ingresso/uscita, dipendenze, test e threat review.
- **MOSAIC-S22-R02:** nessuna fase viene dichiarata completa per la sola presenza di mockup o codice non eseguibile.
- **MOSAIC-S22-R03:** ogni verticale include UI/API/DB/policy/test/documentazione dove applicabile.
- **MOSAIC-S22-R04:** decisioni aperte sono risolte tramite ADR e benchmark; non vengono inventate.
- **MOSAIC-S22-R05:** ogni milestone conserva rollback e compatibilità.
- **MOSAIC-S22-R06:** test e sviluppo iniziali usano dati sintetici o autorizzati.

---

## 23. Requisiti non funzionali e parametri aperti

### 23.1 Sicurezza

Least privilege, cifratura, isolamento, audit, vulnerability management e aggiornamenti firmati. Ogni dominio deve avere threat review.

### 23.2 Affidabilità

Idempotenza, retry controllati, backup, restore testato e degradazione sicura. Nessuna operazione critica deve fallire silenziosamente.

### 23.3 Prestazioni

SLO definiti solo dopo benchmark realistici. Misurare latenza, throughput, risorse, code, storage e comportamento sotto carico. Non inventare capacità.

### 23.4 Usabilità

Flussi coerenti, accessibilità, stato job visibile, classificazione e provenienza comprensibili, errori recuperabili e azioni non autorizzate non offerte.

### 23.5 Manutenibilità

Domini separati, contratti versionati, migrazioni testate, documentazione API, logging strutturato e decisioni tracciate.

### 23.6 Parametri aperti

Timeout, rate limit, quote, retention numerica, RPO/RTO, hardware, SLO, compatibilità Windows minima, regioni, broker, framework UI/backend, provider KMS/TSA, catalogo moduli e termini commerciali.

- **MOSAIC-S23-R01:** ogni parametro aperto ha owner, opzioni, impatto e metodo di verifica.
- **MOSAIC-S23-R02:** valori operativi non sono hard-coded senza configurazione e validazione.
- **MOSAIC-S23-R03:** benchmark precede approvazione di SLO/capacità.
- **MOSAIC-S23-R04:** limiti di sicurezza non sono indeboliti per migliorare performance senza change request.

---

## 24. Istruzioni operative per l'AI sviluppatrice

### Requisiti di processo

- **MOSAIC-S24-R01:** leggere l'intera specifica e mantenere inventario requisiti con ID, stato e dipendenze.
- **MOSAIC-S24-R02:** non sovrascrivere decisioni APPROVATE; conflitti richiedono change request.
- **MOSAIC-S24-R03:** prima del codice definire architettura, threat model, modello dati e milestone.
- **MOSAIC-S24-R04:** repository deve contenere README, ADR, OpenAPI, migrazioni, test e CI.
- **MOSAIC-S24-R05:** implementare vertical slice funzionanti.
- **MOSAIC-S24-R06:** ogni funzione ha test unitari/integration e autorizzazione server-side.
- **MOSAIC-S24-R07:** test tenant isolation su query, relazioni, cache, export, indici e job.
- **MOSAIC-S24-R08:** usare ambienti controllati e dati sintetici/autorizzati.
- **MOSAIC-S24-R09:** dichiarare solo test realmente eseguiti con comandi, ambiente, output e limiti.
- **MOSAIC-S24-R10:** aggiornare documentazione e decision log a ogni milestone.
- **MOSAIC-S24-R11:** segreti via secret manager/config protetta; mai hard-coded.
- **MOSAIC-S24-R12:** vietato implementare moduli che aggirano auth, access control o misure di sicurezza di sistemi terzi.
- **MOSAIC-S24-R13:** se una decisione aperta blocca, presentare opzioni, impatti e raccomandazione senza fingere approvazione.

### Gate di revisione

Prima di ogni merge verificare: requisiti collegati; diff; migrazioni; test; threat model; segreti; licenze; documentazione; rollback; stato delle decisioni.

---

## 25. Criteri minimi di consegna

Ogni milestone deve consegnare:
1. codice sorgente;
2. istruzioni build/run;
3. dipendenze e licenze;
4. migrazioni;
5. OpenAPI;
6. test e report;
7. threat model aggiornato;
8. diagrammi;
9. decision log;
10. limiti noti;
11. rollback.

### Requisiti

- **MOSAIC-S25-R01:** deliverable di ogni fase è versionato e associato a release/commit.
- **MOSAIC-S25-R02:** istruzioni build/run sono provate in ambiente pulito.
- **MOSAIC-S25-R03:** dipendenze e licenze sono inventariate.
- **MOSAIC-S25-R04:** report test distingue PASS, FAIL, BLOCKED e NOT RUN.
- **MOSAIC-S25-R05:** limiti e rischi residui sono dichiarati.
- **MOSAIC-S25-R06:** rollback e recovery sono descritti e testati quando applicabile.
- **MOSAIC-S25-R07:** nessuna dichiarazione “production-ready” prima del completamento di sicurezza, isolamento, backup/restore, audit, chiavi, update e approvazione formale.

---

## 26. Glossario

| Termine | Definizione operativa |
|---|---|
| ABAC | Attribute-Based Access Control: autorizzazione basata su attributi di soggetto, risorsa, azione e contesto |
| RBAC | Role-Based Access Control: autorizzazione basata su ruoli |
| PDP | Policy Decision Point: componente che valuta e restituisce decisione di policy |
| PEP | Policy Enforcement Point: componente che applica la decisione |
| RLS | Row-Level Security: controlli PostgreSQL a livello di riga |
| KMS | Key Management Service: gestione ciclo di vita delle chiavi |
| HSM | Hardware Security Module: protezione hardware delle chiavi/operazioni crittografiche |
| BYOK | Bring Your Own Key: chiavi fornite/controllate dal cliente secondo modello concordato |
| TSA | Time Stamping Authority: autorità di marcatura temporale |
| RPO | Recovery Point Objective: perdita massima dati tollerabile nel ripristino |
| RTO | Recovery Time Objective: tempo obiettivo di ripristino |
| DLQ | Dead Letter Queue: coda per messaggi non elaborabili dopo policy di retry |
| Outbox/Inbox | Pattern per rendere affidabile la pubblicazione/ricezione di eventi rispetto alle transazioni |
| OSINT | Open Source Intelligence: raccolta e analisi di informazioni da fonti accessibili e utilizzabili legittimamente |
| SoD | Separation of Duties: separazione di compiti incompatibili per ridurre conflitti e abusi |

### Requisiti

- **MOSAIC-S26-R01:** termini tecnici usati in UI/API/documentazione devono essere coerenti con questo glossario.
- **MOSAIC-S26-R02:** ogni acronimo nuovo viene definito nella documentazione.
- **MOSAIC-S26-R03:** il glossario è aggiornato quando ADR o API introducono nuovi concetti.

---

## Stato di completezza di questo documento

Le sezioni 19–26 sono state scomposte in requisiti, ma molte richiedono decisioni ulteriori, benchmark, approvazioni o prove. Questa specifica dettagliata non dichiara alcuna funzionalità implementata o testata. Le sezioni 0–26 devono essere tracciate nel registro centrale e aggiornate quando un requisito passa da design a implementazione e poi a verifica.
