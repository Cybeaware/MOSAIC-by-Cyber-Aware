# MOSAIC — Specifica funzionale e tecnica dettagliata (sezioni 1–10)

**Fonte:** Specifica tecnica MOSAIC v1.0, 03/12/2026.  
**Stato:** decomposizione tecnica F0. Non equivale a implementazione o collaudo.  
**Regola:** APPROVATO, PROPOSTA, APERTO e DA VERIFICARE mantengono il significato della fonte.

## Convenzioni di tracciabilità

Gli identificativi `MOSAIC-Sxx-Rnn` sono identificativi interni dei requisiti derivati. Non modificano lo stato decisionale della specifica. Ogni requisito deve essere collegato a implementazione, test, evidenza e milestone.

---

## 1. Identità e obiettivo del prodotto

**Decisioni di origine:** nome MOSAIC, MOSAIC Intelligence Platform, Cyber Aware; piattaforma OSINT generalista e modulare. Payoff proposto. Verifica legale del nome aperta.

### 1.1 Perimetro funzionale

La piattaforma deve organizzare un ciclo investigativo completo:
1. creazione di workspace e indagine;
2. definizione di obiettivi e perimetro;
3. selezione di moduli e fonti consentite;
4. pianificazione e raccolta autorizzata;
5. conservazione dei dati grezzi e delle evidenze;
6. normalizzazione e validazione;
7. gestione di entità, attributi e relazioni;
8. correlazione assistita e revisione umana;
9. collaborazione con permessi espliciti;
10. report ed export controllati;
11. audit e amministrazione.

### 1.2 Requisiti

- **MOSAIC-S01-R01:** l'applicazione deve identificarsi come MOSAIC Intelligence Platform di Cyber Aware in interfaccia, documentazione e metadati di prodotto.
- **MOSAIC-S01-R02:** le aree funzionali devono essere modulari e attivabili secondo piano, licenza, configurazione e autorizzazioni.
- **MOSAIC-S01-R03:** il modello deve supportare utenti individuali e organizzazioni senza assumere un solo settore verticale.
- **MOSAIC-S01-R04:** nuove categorie di fonti e moduli devono poter essere aggiunte attraverso contratti e manifest versionati, senza modificare il nucleo investigativo.
- **MOSAIC-S01-R05:** i termini “dato”, “osservazione”, “evidenza”, “interpretazione”, “correlazione” e “conclusione” devono restare distinti in UI, API e report.
- **MOSAIC-S01-R06:** il prodotto deve rendere visibili provenienza, classificazione, stato di verifica e limiti dei risultati.
- **MOSAIC-S01-R07:** payoff, marchio, dominio e disponibilità legale del nome restano **DA VERIFICARE**; non presentare una verifica legale come già eseguita.

### 1.3 Aree applicative previste

Dashboard; identità e profilo; organizzazioni e team; indagini; catalogo moduli; configurazione raccolte; monitor job; osservazioni e risultati; evidenze; graph; ricerca; report; condivisione; audit autorizzato; amministrazione; licenze e impostazioni.

### 1.4 Criteri di accettazione

- Tutte le aree previste sono mappate in navigazione e matrice permessi.
- Un modulo dimostrativo può essere aggiunto attraverso il manifest senza introdurre dipendenze nel dominio indagini.
- I report distinguono fatti documentati e interpretazioni.
- Nessun elemento UI comunica che un risultato automatico sia verificato se non lo è.

**Dipendenze:** sezioni 2–20. **Milestone:** F0–F7.

---

## 2. Modelli di distribuzione — D-001 APPROVATO

### 2.1 Requisito architetturale

Un solo prodotto, core logico, modello dati, contratti API e formato dei moduli. I profili SaaS, Dedicated e Self-hosted differiscono tramite configurazione, deployment e responsabilità operative; non tramite fork.

### 2.2 Requisiti

- **MOSAIC-S02-R01:** ogni installazione possiede un identificativo univoco e un profilo di distribuzione.
- **MOSAIC-S02-R02:** configurazioni di deployment devono essere esterne al codice applicativo e validate all'avvio.
- **MOSAIC-S02-R03:** le migrazioni DB devono essere comuni e versionate per tutti i profili.
- **MOSAIC-S02-R04:** funzionalità abilitate, limiti e servizi disponibili devono essere risolti tramite capability/entitlement e configurazione server-side.
- **MOSAIC-S02-R05:** il profilo non deve disattivare controlli minimi di sicurezza, audit o autorizzazione.
- **MOSAIC-S02-R06:** federazione tra installazioni disabilitata per default; ogni collegamento richiede configurazione esplicita, autenticazione, autorizzazione, audit e isolamento.
- **MOSAIC-S02-R07:** procedure di installazione, backup, aggiornamento e diagnosi devono essere documentate separatamente per responsabilità operative, non per fork software.

### 2.3 Profili

| Profilo | Responsabilità primarie | Requisiti specifici |
|---|---|---|
| SaaS | Cyber Aware gestisce infrastruttura e control plane | Isolamento tenant rigoroso, monitoraggio centralizzato, gestione chiavi e backup coerenti |
| Enterprise Dedicated | Perimetro infrastrutturale dedicato al cliente | Configurazione dedicata, responsabilità chiavi/backup/aggiornamenti contrattualizzate |
| Self-hosted | Cliente gestisce installazione e infrastruttura secondo contratto | Installer, prerequisiti, aggiornamento, backup/restore, diagnostica e supporto |

### 2.4 Criteri di accettazione

- Le tre modalità eseguono la stessa suite di test di dominio.
- La stessa versione di migrazioni può essere applicata ai tre profili.
- Nessuna feature di sicurezza può essere bypassata cambiando profilo.
- Test di configurazione falliscono in modo chiaro in presenza di valori obbligatori mancanti o incompatibili.

**Stato:** D-001 APPROVATO. **Milestone:** F0 design; F1–F7 implementazione progressiva.

---

## 3. Architettura worker — D-002 APPROVATO

### 3.1 Componenti

- **Control Plane:** registra worker, mantiene stato/capability, applica policy e assegna job.
- **Worker Registry:** identità macchina, installazione, versione, stato, regione, capacità, moduli disponibili.
- **Orchestrator:** seleziona worker compatibili, crea tentativi, gestisce timeout, retry, deduplica e riassegnazione.
- **Worker Agent:** riceve un job autorizzato, verifica il contesto, esegue un modulo isolato e restituisce output firmati/autenticati secondo protocollo.
- **Module Runtime:** ambiente isolato del modulo, con limiti di risorse e rete.

### 3.2 Requisiti

- **MOSAIC-S03-R01:** ogni worker ha machine_id univoco, installazione di appartenenza e credenziali revocabili.
- **MOSAIC-S03-R02:** registrazione e rotazione credenziali richiedono un flusso autenticato e auditato; nessun segreto predefinito condiviso.
- **MOSAIC-S03-R03:** il worker comunica preferibilmente outbound via TLS; porte inbound pubbliche non sono prerequisito.
- **MOSAIC-S03-R04:** heartbeat include stato, versione, moduli, capacità e timestamp; dati non necessari non vengono raccolti.
- **MOSAIC-S03-R05:** orchestrator verifica installazione, organizzazione, classificazione, regione, versione, capacità, disponibilità e policy prima dell'assegnazione.
- **MOSAIC-S03-R06:** payload del job contiene solo dati e permessi minimi necessari; credenziali e segreti sono temporanei e scoped.
- **MOSAIC-S03-R07:** il worker non può modificare ruoli/policy, accedere liberamente al DB o richiedere dati al di fuori del job.
- **MOSAIC-S03-R08:** moduli isolati, preferibilmente container, con filesystem, CPU, memoria, durata ed egress limitati.
- **MOSAIC-S03-R09:** ogni job ha identificativo, versione, idempotency key, tentativi e stato tracciati.
- **MOSAIC-S03-R10:** retry e riassegnazione non devono generare effetti duplicati non gestiti.
- **MOSAIC-S03-R11:** worker offline, timeout, crash e credenziali revocate producono stati espliciti e audit.
- **MOSAIC-S03-R12:** federazione tra installazioni è disabilitata salvo accordo esplicito, trust configurato e policy verificabili.

### 3.3 Macchina a stati proposta

`registered → online → busy → online`; stati alternativi: `degraded`, `offline`, `revoked`, `quarantined`. La transizione effettiva è autorizzata dal control plane; il worker non può auto-riabilitarsi dopo revoca/quarantena.

Job: `queued → assigned → running → succeeded | failed | timed_out | cancelled`. Gli stati di retry e DLQ devono essere distinguibili; un job terminale non viene riaperto silenziosamente.

### 3.4 Criteri di accettazione

- Un worker appartenente a un'installazione non riceve job di un'altra installazione.
- Una credenziale revocata non può autenticare heartbeat o job successivi.
- Un retry ripetuto con la stessa chiave non duplica l'effetto applicativo.
- Un job classificato oltre la capacità del worker viene negato e registrato.
- Un worker compromesso non ottiene credenziali DB o permessi globali.

**Dipendenze:** 4, 6, 10, 13, 15, 17, 20. **Milestone:** F3, con hardening F6.

---

## 4. Archiviazione — D-003 APPROVATO

### 4.1 Domini di storage

- PostgreSQL: dati strutturati, relazioni, metadati e stato.
- Object storage S3-compatible: originali, derivati, documenti e file volumetrici.
- Redis: cache, temporanei e supporto code/cache; mai archivio definitivo.
- Audit archive: archivio separato e protetto per eventi e checkpoint.

### 4.2 Requisiti

- **MOSAIC-S04-R01:** destinazione storage risolta da policy di installazione, organizzazione, indagine, categoria e classificazione.
- **MOSAIC-S04-R02:** backend valida destinazione, autorizzazioni e classificazione prima di ogni scrittura/lettura/trasferimento.
- **MOSAIC-S04-R03:** metadati DB e oggetto devono essere correlabili tramite identificativo stabile e stato transazionale/compensativo.
- **MOSAIC-S04-R04:** upload incompleto o fallito non deve apparire come evidenza acquisita e verificata.
- **MOSAIC-S04-R05:** hash crittografico calcolato sul contenuto effettivamente ricevuto; algoritmo e versione registrati.
- **MOSAIC-S04-R06:** Redis non contiene l'unica copia di un dato necessario alla ricostruzione.
- **MOSAIC-S04-R07:** cache e copie temporanee rispettano tenant, classificazione, retention e revoche.
- **MOSAIC-S04-R08:** worker può conservare solo temporanei autorizzati, con scadenza e cancellazione verificabile.
- **MOSAIC-S04-R09:** deduplicazione fisica non deve rivelare a tenant diversi l'esistenza di un oggetto.
- **MOSAIC-S04-R10:** cifratura, backup, residenza e retention sono policy configurabili; i parametri numerici restano aperti finché non approvati.

### 4.3 Classificazione dati

Livelli: Pubblico, Interno, Riservato, Altamente riservato. La classificazione limita destinazioni, accessi, trasferimenti e assegnazione worker. Fonte accessibile pubblicamente non significa dato automaticamente Pubblico.

### 4.4 Criteri di accettazione

- Tentativo di scrittura su destinazione incompatibile è negato lato backend.
- Nessun record segnala upload riuscito se l'oggetto non è persistito e verificato secondo il flusso.
- La cancellazione/eviction cache non elimina l'unica copia persistente.
- I test simulano storage non disponibile, upload parziale, retry e oggetti orfani.

**Stato:** D-003 APPROVATO; chiavi, backup, retention, data residency e copie worker APERTI/DA VERIFICARE.

---

## 5. Identità e autenticazione — D-004 APPROVATO

### 5.1 Modello

Identità personale unica per ambiente di identità; appartenenze organizzative multiple separate. L'autenticazione stabilisce chi è l'utente; l'autorizzazione decide cosa può fare nel contesto richiesto.

### 5.2 Requisiti

- **MOSAIC-S05-R01:** account utente con identificativo immutabile e stato esplicito.
- **MOSAIC-S05-R02:** supporto previsto per email/password, passkey, provider esterni, OIDC e SAML 2.0; implementazione per provider per milestone.
- **MOSAIC-S05-R03:** email verificata secondo policy; account linking esterno solo con prova di controllo di entrambe le identità e consenso esplicito.
- **MOSAIC-S05-R04:** coincidenza email non unisce account.
- **MOSAIC-S05-R05:** MFA obbligatoria per Owner e Admin; step-up richiesto per operazioni sensibili secondo policy.
- **MOSAIC-S05-R06:** sessione identificabile, creata, scaduta, revocabile singolarmente e globalmente.
- **MOSAIC-S05-R07:** revoca membership, ruolo o permesso invalida o rivaluta le sessioni/token pertinenti prima del successivo accesso protetto.
- **MOSAIC-S05-R08:** organizzazione può imporre SSO senza modificare il modello identità personale.
- **MOSAIC-S05-R09:** break-glass richiede MFA, motivazione, ambito limitato, durata controllata, audit e notifica.
- **MOSAIC-S05-R10:** SCIM 2.0 è previsto per Enterprise; non dichiarare supporto finché non implementato e testato.
- **MOSAIC-S05-R11:** installazioni diverse non condividono automaticamente sessioni, identità federate o autorizzazioni.

### 5.3 Dati concettuali

`users`, `user_emails`, `auth_identities`, `user_credentials`, `user_mfa_methods`, `user_sessions`, `user_recovery_events`, `external_identity_links`. Il disegno fisico, hashing password, passkey, recovery e gestione token richiede ADR e threat review.

### 5.4 Criteri di accettazione

- Account con stessa email ma provider non collegato non ottiene accesso al profilo esistente.
- MFA non configurata blocca l'accesso amministrativo.
- Revoca sessione impedisce uso successivo del relativo token/session identifier.
- Login e reset password hanno rate limit, errori non enumerabili e audit senza segreti.
- Nessun token o password compare nei log.

**Stato:** D-004 APPROVATO. **Dipendenze:** 6, 7, 15, 20. **Milestone:** F1 e successivi.

---

## 6. Autorizzazioni — D-005 APPROVATO

### 6.1 Modello decisionale

RBAC assegna capacità tramite ruoli; ABAC valuta attributi di soggetto, risorsa, azione, contesto e policy. PDP decide; PEP applica il risultato. Il backend è autoritativo.

Scope gerarchici:
- L1 installazione;
- L2 organizzazione;
- L3 team/unità;
- L4 indagine;
- L5 risorsa.

Le restrizioni superiori prevalgono su autorizzazioni inferiori più permissive. Non esiste ereditarietà o condivisione implicita.

### 6.2 Requisiti

- **MOSAIC-S06-R01:** ogni operazione protetta deve passare da un PEP server-side.
- **MOSAIC-S06-R02:** default deny; solo decisione allow esplicita consente l'operazione.
- **MOSAIC-S06-R03:** deny prevale su allow in conflitto.
- **MOSAIC-S06-R04:** PDP restituisce allow, deny o indeterminate con motivazione/policy version; indeterminate viene trattato come deny.
- **MOSAIC-S06-R05:** policy valuta utente/worker, ruolo, appartenenza, scope, risorsa, classificazione, scadenza, stato, contesto e azione.
- **MOSAIC-S06-R06:** permessi distinti per visualizzare, creare, modificare, annotare, verificare, scaricare, esportare, condividere, cancellare, amministrare e gestire policy.
- **MOSAIC-S06-R07:** accesso a oggetto non autorizzato non deve rivelare esistenza o metadati oltre quanto consentito.
- **MOSAIC-S06-R08:** ogni eccezione è esplicita, motivata, scoped, temporanea, approvata e revocabile.
- **MOSAIC-S06-R09:** il richiedente non può auto-approvare richieste soggette a Separation of Duties.
- **MOSAIC-S06-R10:** operazioni sensibili possono richiedere doppia approvazione.
- **MOSAIC-S06-R11:** worker riceve autorizzazione per singolo job, non ruolo generico esteso.
- **MOSAIC-S06-R12:** controlli sono applicati anche a cache, export, ricerca, code, indici e storage.

### 6.3 Matrice minima da implementare

Per ogni combinazione ruolo/azione/risorsa definire allow/deny esplicito. La matrice Owner/Admin/Operator/Viewer della sezione 7 costituisce il set iniziale; non sostituisce attributi e policy superiori.

### 6.4 Criteri di accettazione

- Test negativi per ogni endpoint e ogni ruolo.
- Manipolazione di UUID o organization_id non consente accesso a risorse altrui.
- Scadenza e revoca sono applicate senza attendere logout manuale.
- PDP indisponibile/indeterminate non causa fail-open.
- Export, download, preview e ricerca usano lo stesso perimetro autorizzativo.

**Stato:** D-005 APPROVATO. **Milestone:** F1–F2 e verifica in ogni milestone.

---

## 7. Utenti, organizzazioni e indagini

### 7.1 Organizzazioni

Gerarchie flessibili con unità, team, gruppi e membership multiple. Inviti interni/esterni includono organizzazione di origine, sponsor, scope, durata, stato e revoca. Condivisione interaziendale limitata alle risorse specifiche.

### 7.2 Ruoli indagine

| Ruolo | Capacità di riferimento | Divieti espliciti |
|---|---|---|
| Owner | controllo completo dell'indagine | nessuno oltre alle policy superiori; unico a trasferire ownership e cancellare definitivamente |
| Admin | gestione operativa e partecipanti | non trasferisce ownership, non elimina definitivamente |
| Operator | analisi autorizzate, evidenze, annotazioni e risultati | non amministra ownership/policy fuori ambito |
| Viewer | lettura autorizzata | nessuna modifica o esecuzione non esplicitamente concessa |

### 7.3 Requisiti

- **MOSAIC-S07-R01:** un utente può appartenere a più organizzazioni con ruoli e scope indipendenti.
- **MOSAIC-S07-R02:** gerarchie organizzative hanno vincoli di integrità e transazioni atomiche.
- **MOSAIC-S07-R03:** invito ha token non indovinabile, scadenza, sponsor, origine, scope, stato e revoca.
- **MOSAIC-S07-R04:** accettazione invito richiede identità autenticata e verifica delle condizioni.
- **MOSAIC-S07-R05:** nessun invito concede automaticamente accesso all'intero workspace.
- **MOSAIC-S07-R06:** ogni indagine ha esattamente un proprietario principale attivo.
- **MOSAIC-S07-R07:** trasferimento ownership richiede controllo del proprietario corrente, destinatario valido, transazione atomica e audit.
- **MOSAIC-S07-R08:** cancellazione permanente è disponibile solo al proprietario e deve rispettare legal hold, retention e policy.
- **MOSAIC-S07-R09:** accesso può avere scadenza, proroga e riattivazione controllata.
- **MOSAIC-S07-R10:** scadenza viene controllata lato backend a ogni accesso e per token/sessioni.
- **MOSAIC-S07-R11:** modalità Manuale, Assistita e Automatica sono per singola indagine, con limiti e policy espliciti.
- **MOSAIC-S07-R12:** modalità Automatica non amplia autorizzazioni, classificazione o fonti ammesse.

### 7.4 Criteri di accettazione

- Viewer non modifica dati né avvia raccolte.
- Admin non può trasferire proprietà né cancellare permanentemente.
- Invito scaduto/revocato non è accettabile.
- Rimozione da team o indagine revoca immediatamente l'accesso.
- Una modalità automatica non può eseguire un'azione che il ruolo dell'indagine non può eseguire.

**Dipendenze:** 5, 6, 8, 10, 11, 15. **Milestone:** F1–F2.

---

## 8. Dati investigativi, evidenze e provenienza

### 8.1 Entità concettuali

- **Evidence:** oggetto logico investigativo.
- **Acquisition:** singolo evento/occasione di acquisizione.
- **Evidence File:** file originale o oggetto conservato.
- **Derivative:** copia trasformata/normalizzata, collegata all'originale.
- **Observation:** dato osservato da fonte/metodo.
- **Annotation:** nota/interpretazione attribuita a un attore.
- **Validation:** esito di una verifica con metodo e responsabile.
- **Custody Event:** evento append-only nella catena di custodia.

### 8.2 Requisiti

- **MOSAIC-S08-R01:** ogni entità investigativa appartiene a una singola indagine.
- **MOSAIC-S08-R02:** collegamento cross-investigation è esplicito, autorizzato, motivato e auditato.
- **MOSAIC-S08-R03:** nessuna osservazione/evidenza è resa visibile automaticamente in un'altra indagine.
- **MOSAIC-S08-R04:** evidenza, acquisizione, file, originale, normalizzazione e derivati sono record/concetti separati.
- **MOSAIC-S08-R05:** originali immutabili; trasformazioni generano nuovi derivati e non sovrascrivono.
- **MOSAIC-S08-R06:** più acquisizioni e versioni sono supportate senza perdere cronologia.
- **MOSAIC-S08-R07:** deduplicazione fisica, se consentita, conserva riferimenti logici separati e confini tenant/crypto.
- **MOSAIC-S08-R08:** catena di custodia registra fonte, ID, timestamp UTC, metodo, modulo/versione/config non segreta, worker, hash, trasformazioni, strumenti, trasferimenti, verifiche e attore.
- **MOSAIC-S08-R09:** eventi custody append-only; rettifiche sono nuovi eventi che referenziano l'evento corretto.
- **MOSAIC-S08-R10:** stati ammessi: Acquisita, Da verificare, Verificata, Contestata, Non attendibile, Archiviata.
- **MOSAIC-S08-R11:** fatto, interpretazione e opinione hanno tipizzazione distinta.
- **MOSAIC-S08-R12:** digest crittografico attesta corrispondenza dei byte, non autenticità della fonte o veridicità.
- **MOSAIC-S08-R13:** download, verifica, annotazione, trasformazione e trasferimento sono autorizzati e auditati.
- **MOSAIC-S08-R14:** ogni trasformazione registra tool/versione, input, output, timestamp e attore/job.

### 8.3 Flusso di acquisizione

1. Verifica autorizzazione, policy fonte e classificazione.
2. Crea acquisition in stato pending.
3. Riceve contenuto in area temporanea controllata.
4. Calcola hash sull'originale ricevuto.
5. Persistenza oggetto e metadati con gestione degli errori.
6. Verifica leggibilità/integrità del contenuto persistito.
7. Registra evento custody e stato acquisizione.
8. Pubblica il risultato solo quando tutte le fasi richieste sono completate.

Un errore intermedio deve lasciare uno stato riconciliabile, non una falsa acquisizione riuscita.

### 8.4 Criteri di accettazione

- Ogni file originale ha hash, algoritmo, dimensione e acquisition collegati.
- Tentativo di sovrascrittura dell'originale viene rifiutato.
- Derivato non modifica hash o contenuto dell'originale.
- Ogni correzione di custody produce nuovo evento.
- Utente di altra indagine non può dedurre presenza/assenza di evidenza.
- I test includono upload parziale, crash, retry, oggetto mancante, digest errato e restore.

**Dipendenze:** 4, 6, 7, 10, 11, 15, 16, 18. **Milestone:** F4, con fondazioni F1.

---

## 9. Knowledge graph e risoluzione entità

### 9.1 Modello

Entità, osservazioni, identificatori, attributi, relazioni e correlazioni sono distinti. Relazioni tipizzate, direzionali, temporali e provviste di provenienza, confidenza e stato verifica.

### 9.2 Requisiti

- **MOSAIC-S09-R01:** ogni entità è scoped all'indagine proprietaria.
- **MOSAIC-S09-R02:** attributo mantiene valore, tipo, validità temporale, provenienza e stato di verifica.
- **MOSAIC-S09-R03:** relazioni hanno tipo, direzione, intervallo temporale, provenienza, confidenza e stato.
- **MOSAIC-S09-R04:** correlazione automatica/AI è etichettata come suggerimento e non come fatto verificato.
- **MOSAIC-S09-R05:** risoluzione restituisce certo, probabile o incerto con motivazioni e segnali utilizzati.
- **MOSAIC-S09-R06:** valutazione considera identificatori, attributi, provenienza, affidabilità, tempo e contraddizioni.
- **MOSAIC-S09-R07:** merge e split sono reversibili e auditati.
- **MOSAIC-S09-R08:** merge logico non cancella record originari.
- **MOSAIC-S09-R09:** similarità o punteggio AI da soli non autorizzano fusione definitiva.
- **MOSAIC-S09-R10:** collegamento tra indagini è esplicito e autorizzato.
- **MOSAIC-S09-R11:** PostgreSQL resta fonte autorevole; PostGIS supporta geodati.
- **MOSAIC-S09-R12:** database grafico specializzato non è prerequisito iniziale.

### 9.3 UX richiesta

Vista grafo filtrabile per indagine e permessi; legenda per tipo/stato; dettaglio nodo/relazione con provenienza; cronologia; evidenza che supporta il collegamento; azione di conferma/rifiuto con motivazione; undo controllato di merge/split.

### 9.4 Criteri di accettazione

- Un suggerimento AI non compare come relazione verificata.
- Contraddizioni sono mostrate e non cancellate da un merge.
- Split ripristina la distinzione logica senza perdere osservazioni.
- Le query grafo applicano gli stessi permessi e scope della ricerca.
- Dati di un'indagine non compaiono nel grafo di un'altra senza collegamento autorizzato.

**Dipendenze:** 6, 8, 10, 18. **Milestone:** F4–F5.

---

## 10. Classificazione e AI

### 10.1 Classificazione

Livelli: Pubblico, Interno, Riservato, Altamente riservato. Etichette di sensibilità sono separate dal livello. Default Interno; incertezza -> Riservato; Pubblico solo con condizioni specifiche. Fonte pubblica non implica livello Pubblico.

### 10.2 Requisiti di classificazione

- **MOSAIC-S10-R01:** ogni oggetto classificabile ha livello esplicito e policy/versione di assegnazione.
- **MOSAIC-S10-R02:** motore deterministico applica regole obbligatorie e precede eventuali suggerimenti AI.
- **MOSAIC-S10-R03:** conflitto di classificazione porta al livello più protettivo.
- **MOSAIC-S10-R04:** aumento automatico consentito se regole lo prevedono; riduzione non automatica.
- **MOSAIC-S10-R05:** copia conserva classificazione originale; derivato eredita normalmente la più restrittiva.
- **MOSAIC-S10-R06:** correlazione può aumentare classificazione del risultato.
- **MOSAIC-S10-R07:** report/export non riducono automaticamente classificazione.
- **MOSAIC-S10-R08:** declassificazione richiede richiesta motivata, autorità, approvazione, audit e ambito esplicito.
- **MOSAIC-S10-R09:** destinazione/worker incompatibile con classificazione è escluso dal scheduler.
- **MOSAIC-S10-R10:** indisponibilità AI non disattiva il motore deterministico.

### 10.3 AI

Casi d'uso previsti: estrazione, entity recognition, suggerimenti di relazioni, contraddizioni, ricerca semantica, sintesi e supporto report.

- **MOSAIC-S10-R11:** AI riceve solo dati minimi autorizzati e classificati compatibili con provider/ambiente.
- **MOSAIC-S10-R12:** AI non accede direttamente a DB, credenziali, segreti o strumenti non autorizzati.
- **MOSAIC-S10-R13:** input esterni sono trattati come dati non attendibili; protezioni contro prompt injection e istruzioni incorporate.
- **MOSAIC-S10-R14:** output è validato secondo schema e marcato come suggerimento finché non revisionato.
- **MOSAIC-S10-R15:** modello, versione, prompt template versionato, timestamp e parametri non segreti sono tracciati.
- **MOSAIC-S10-R16:** decisioni ad alto impatto richiedono revisione umana.
- **MOSAIC-S10-R17:** AI non concede permessi, non modifica policy e non declassifica.
- **MOSAIC-S10-R18:** provider AI è sostituibile; dati non devono essere trasferiti a provider non approvati.
- **MOSAIC-S10-R19:** indisponibilità o output non valido dell'AI produce errore controllato, non bypass di sicurezza.
- **MOSAIC-S10-R20:** i risultati AI mantengono riferimenti alle evidenze e alle fonti utilizzate.

### 10.4 Criteri di accettazione

- Prompt injection in documento acquisito non può impartire comandi al sistema.
- Output AI non può eseguire tool non presenti in allowlist.
- Dati classificati non vengono inviati a provider non compatibile.
- Classificazione deterministica continua a funzionare quando AI è disattivata.
- Declassificazione senza approvazione viene negata e auditata.
- Un suggerimento di entità/relazione non viene marcato verificato senza azione umana autorizzata.

**Dipendenze:** 4, 6, 8, 9, 13, 15, 16, 17, 18. **Milestone:** F2, F4, F5 e validazione F6.
