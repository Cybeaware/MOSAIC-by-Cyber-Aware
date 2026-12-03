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
| 0 | Regole vincolanti, gestione modifiche, ambienti autorizzati | APPROVATO | Da applicare a ogni milestone; baseline registrata qui |
| 1 | Identità prodotto, finalità, pubblico, marchio | APPROVATO per identità e finalità; verifica marchio APERTA | Nome e branding presenti; verifica marchio/domino non svolta |
| 2 | Distribuzione SaaS, Dedicated, Self-hosted | D-001 APPROVATO | NON IMPLEMENTATO; progettare profili di deployment senza fork |
| 3 | Control plane, worker, orchestrazione distribuita | D-002 APPROVATO | NON IMPLEMENTATO |
| 4 | Storage ibrido, classificazione, destinazioni | D-003 APPROVATO; dettagli crittografia/retention APERTI | SQLite e filesystem locali nel prototipo; migrazione architetturale necessaria |
| 5 | Identità, autenticazione, MFA, SSO, sessioni | D-004 APPROVATO; SCIM pianificato | NON IMPLEMENTATO |
| 6 | RBAC + ABAC, PDP/PEP, deny-by-default, SoD | D-005 APPROVATO | NON IMPLEMENTATO |
| 7 | Organizzazioni, team, inviti, ruoli, indagini, autonomia | Decisioni funzionali approvate; dettagli tecnici da consolidare | Indagini basilari IMPLEMENTATE PARZIALMENTE; organizzazioni/ruoli/scadenze NON IMPLEMENTATI |
| 8 | Evidenze, acquisizioni, originali, derivati, provenienza, catena di custodia | Decisioni approvate | Upload/hash/download/verifica IMPLEMENTATI PARZIALMENTE; immutabilità, acquisizioni multiple, eventi append-only e catena di custodia NON IMPLEMENTATI |
| 9 | Knowledge graph, entity resolution, relazioni temporali | Decisioni approvate | NON IMPLEMENTATO |
| 10 | Classificazione, motore deterministico, AI e supervisione umana | Decisioni approvate | NON IMPLEMENTATO |
| 11 | PostgreSQL, 12 schemi, convenzioni, RLS e migrazioni | APPROVATO | NON IMPLEMENTATO; SQLite è solo persistenza provvisoria del prototipo |
| 12 | Progettazione domini e decisioni DB-01…DB-70 / P-01…P-04M/N | Decisioni di disegno approvate; DDL P-04 precedente non approvato né testato | NON IMPLEMENTATO; necessario modello consolidato e migrazioni verificabili |
| 13 | API versionate, OpenAPI, worker API, messaggistica, Outbox/Inbox | PROPOSTA; framework/broker APERTI | API FastAPI non ancora versionata secondo contratto; OpenAPI generata automaticamente, non baseline contrattuale |
| 14 | Client Windows e UX | PROPOSTA; framework desktop APERTO | NON IMPLEMENTATO; frontend web esistente |
| 15 | Audit sicurezza/operazioni/attività, integrità e attestazioni | Decisioni e obiettivi approvati | NON IMPLEMENTATO |
| 16 | Retention, privacy, cifratura, backup, DR, RPO/RTO | Architettura ibrida approvata; parametri e fornitori APERTI | NON IMPLEMENTATO; nessuna prova DR documentata |
| 17 | Manifest moduli, fonti, limiti e policy d'uso | Decisioni approvate | NON IMPLEMENTATO; nessun catalogo operativo |
| 18 | Report, ricerca, integrazioni e segreti | Direzioni approvate/proposte; provider APERTI | NON IMPLEMENTATO |
| 19 | Piani, licenze, quote e commercializzazione | PROPOSTA; prezzi/termini APERTI | NON IMPLEMENTATO |
| 20 | Ambienti, deployment, aggiornamenti, monitoraggio | Direzioni approvate; dettagli da definire | Docker Compose presente; pipeline, update firmati, monitoraggio e DR NON VERIFICATI |
| 21 | Piano di validazione V-01…V-10 | PIANO APPROVATO, TEST NON ESEGUITI | NON VERIFICATO; nessuna evidenza di esecuzione allegata |
| 22 | Stack proposto e fasi F0–F7 | Stack PROPOSTO; fasi definite | Implementazione iniziale non ancora conforme all'architettura target |
| 23 | Requisiti non funzionali e parametri aperti | Vincoli approvati; SLO/quote/retention/RPO/RTO APERTI | NON VERIFICATO |
| 24 | Istruzioni operative per l'IA | APPROVATO | Da applicare in ogni attività di sviluppo e revisione |
| 25 | Contenuto minimo di ogni consegna | APPROVATO | Questa baseline avvia la documentazione; non costituisce consegna di produzione |
| 26 | Glossario | APPROVATO | Da mantenere coerente con API e documentazione |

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
