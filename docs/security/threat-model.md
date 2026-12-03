# MOSAIC — Threat model iniziale

**Stato:** documento F0 preliminare; da rivedere a ogni milestone e prima del rilascio.  
**Ambito:** architettura target e prototipo esistente. Non è una certificazione né una verifica di sicurezza.

## 1. Obiettivi di sicurezza

- Riservatezza tra installazioni, organizzazioni, team, indagini e risorse.
- Integrità di dati, originali, derivati, provenienza e audit.
- Disponibilità controllata e recuperabilità dopo guasti o incidenti.
- Identità personale e macchina verificabili e revocabili.
- Autorizzazione server-side, classificazione coerente e minimo privilegio.
- Tracciabilità delle operazioni sensibili.
- Uso AI e OSINT entro limiti espliciti e autorizzati.

## 2. Asset da proteggere

1. Account, credenziali, MFA, sessioni e token.
2. Membership, ruoli, policy e deleghe.
3. Dati di organizzazioni e indagini.
4. Originali probatori, derivati, hash, metadati e catena di custodia.
5. Entità, osservazioni, relazioni e risultati di correlazione.
6. Classificazioni, etichette e decisioni del PDP.
7. Chiavi, segreti, credenziali worker e configurazioni.
8. Job, code, risultati dei moduli e storage temporaneo.
9. Audit log, checkpoint, backup e copie remote.
10. Report, export, indici di ricerca e cache.

## 3. Confini di fiducia

- Client web/desktop ↔ API.
- API ↔ identity provider.
- Application services ↔ PDP e Classification Service.
- Application services ↔ PostgreSQL.
- Application services ↔ object storage.
- Control plane ↔ worker remoto.
- Worker ↔ fonti OSINT esterne consentite.
- Sistema principale ↔ AI provider.
- Sistema principale ↔ KMS/HSM e TSA.
- Produzione ↔ backup/DR e audit archive.
- Tenant/organizzazioni differenti all'interno della stessa installazione SaaS.

Ogni confine richiede autenticazione, autorizzazione, validazione input, limiti e logging adeguati.

## 4. Minacce e controlli richiesti

| ID | Minaccia | Impatto | Controlli richiesti |
|---|---|---|---|
| T-01 | Accesso non autorizzato o account compromesso | Esposizione o alterazione dati | MFA per admin, passkey/SSO, session revocation, rate limit, step-up |
| T-02 | Escalation di privilegi / abuso ruolo | Accesso a indagini o funzioni non autorizzate | RBAC+ABAC, PDP/PEP, deny-by-default, SoD, test negativi |
| T-03 | IDOR o manipolazione tenant/investigation ID | Accesso cross-tenant | Scope server-side su ogni query e relazione, RLS, test multi-tenant |
| T-04 | Cache, search index, export o job cross-tenant | Data leakage laterale | Tenant/classification scope in cache, indici, code, export e worker |
| T-05 | Worker compromesso o credenziali rubate | Accesso o raccolta oltre il job | Identità macchina revocabile, scope per-job, egress limitato, isolamento |
| T-06 | Replay, retry o duplicazione job | Duplicati e incoerenza | Idempotency key, Outbox/Inbox, dedupe, DLQ e riconciliazione |
| T-07 | Modifica o sostituzione di un reperto | Perdita integrità probatoria | Originali immutabili, hash verificati, versioni, storage protetto, audit |
| T-08 | Provenienza o timestamp falsificati | Conclusioni investigative errate | Timestamp UTC, actor/method/version, eventi append-only, attestazioni |
| T-09 | Prompt injection o input malevolo per AI | Esfiltrazione o output non sicuro | Isolamento, minimizzazione, tool allowlist, output validation, human review |
| T-10 | AI declassifica o concede accessi | Violazione policy | AI non autoritativa; motore deterministico e PDP prevalgono |
| T-11 | Segreti esposti in codice/log | Compromissione account/servizi | Secret manager, redazione log, rotazione e scansione repository |
| T-12 | Abuso o compromissione fonti/moduli | Accesso illecito o blocco sorgenti | Policy fonti, rate limit, termini d'uso, timeout, manifest e audit |
| T-13 | Ransomware o cancellazione backup | Indisponibilità/perdita dati | Copie immutabili remote, credenziali separate, MFA, test restore |
| T-14 | Alterazione/cancellazione audit | Perdita accountability | Archivio separato append-only, hash chain, checkpoint firmati, dual control |
| T-15 | Fail-open su PDP/KMS/audit/storage | Operazioni senza controllo | Fail-closed selettivo e blocco delle operazioni che richiedono audit durevole |
| T-16 | Deletion non applicata a copie/restore | Retention/privacy non rispettate | Deletion Registry, legal hold, verifica copie e restore |
| T-17 | Federazione implicita tra installazioni | Condivisione non autorizzata | Federation solo esplicita, autenticata, autorizzata, auditata e isolata |
| T-18 | Dipendenze o update compromessi | Esecuzione codice malevolo | Pinning/scan dipendenze, build controllate, update firmati, rollback |

## 5. Rischi specifici del prototipo attuale

Il codice esaminato espone API per creare/listare/modificare indagini e caricare/scaricare/verificare file senza un sistema di autenticazione e autorizzazione. Il database SQLite e la directory locale non forniscono isolamento tenant, gestione chiavi, archivio immutabile o audit forense completo.

**Conseguenza:** usare esclusivamente dati sintetici o autorizzati in ambiente controllato. Non caricare informazioni personali, riservate, classificate o soggette a restrizioni legali. Non esporre il servizio su reti pubbliche.

## 6. Principi di gestione dei guasti

- PDP indeterminato/irraggiungibile: non concedere l'accesso.
- Classification Service indisponibile: mantenere regole deterministiche locali solo se definite e verificate; altrimenti bloccare operazioni sensibili.
- Audit non durevole: bloccare operazioni per cui la registrazione è obbligatoria.
- KMS/HSM non disponibile: non degradare a chiavi in chiaro.
- Worker offline: sospendere o riassegnare il job in modo controllato e idempotente.
- Storage non disponibile: non dichiarare acquisizione completata se originali e metadati non sono stati persistiti coerentemente.
- AI non disponibile: le regole deterministiche e i flussi non AI devono continuare quando sicuro.

## 7. Test di sicurezza obbligatori prima del rilascio

- Test negativi di autorizzazione per ogni ruolo e livello di scope.
- Test isolamento tenant su query, relazioni, cache, export, ricerca, job e storage.
- Revoca immediata di membership, ruolo, sessione e credenziale worker.
- Input malevoli, prompt injection, output AI e tentativi di data exfiltration.
- Retry, duplicati, out-of-order, timeout e crash worker.
- Verifica integrità reperti, versioni e append-only audit.
- Restore backup con applicazione delle cancellazioni pendenti.
- Fail-closed per PDP, KMS, audit, storage e orchestrazione.

Il piano V-01…V-10 della specifica resta approvato come piano ma non risulta eseguito. Ogni esecuzione dovrà produrre log, ambiente, versione, dataset sintetico, risultato e limitazioni.
