# MOSAIC — Piano integrato di consegna F0–F7

Il prodotto è progettato nel suo insieme, ma viene implementato per milestone verificabili. Le fasi non autorizzano a saltare prerequisiti di sicurezza.

| Fase | Obiettivo | Risultato atteso | Gate di uscita |
|---|---|---|---|
| F0 | Requisiti, threat model, UX/architettura, baseline | Inventario tracciabile, architettura, modello concettuale, minacce, ADR e roadmap | Revisione dei requisiti e delle decisioni aperte |
| F1 | Fondamenta tecniche, CI/CD, identità, organizzazioni, sicurezza DB | PostgreSQL, migrazioni, identità, membership, contesto tenant, test RLS | Test di autorizzazione e isolamento superati |
| F2 | Indagini, policy e classificazione | Ownership, ruoli, scadenze, RBAC+ABAC, PDP/PEP, livelli classificazione | Test negativi e revoca immediata |
| F3 | Worker, moduli e orchestrazione | Registry, identità worker, job, Outbox/Inbox, prima fonte/modulo non invasivo consentito | Idempotenza, scope worker e audit job verificati |
| F4 | Evidenze, provenienza, graph e search | Originali/derivati, acquisizioni, custody events, relazioni, risoluzione | Integrità, autorizzazioni e provenienza testate |
| F5 | AI assistita, reporting e collaborazione | Estrazione/suggerimenti con supervisione, report/export, condivisione esplicita | Test AI privacy/security e approvazioni umane |
| F6 | Audit forense, retention, backup/DR e hardening | Archivio append-only, checkpoint, retention, restore, chiavi e hardening | V-01…V-10 applicabili con evidenze e nessun finding bloccante |
| F7 | Beta, pilota e release commerciale | Pacchetti SaaS/Dedicated/Self-hosted, documentazione e supporto | Approvazione formale, legale, sicurezza e operativa |

## Regole di avanzamento

- Ogni fase ha criteri di accettazione, test, evidenze, threat-model update e rollback.
- Critici/Alti bloccano il rilascio; Medi richiedono correzione o waiver formale; Bassi sono pianificati.
- Non dichiarare una fase completata se mancano output riproducibili.
- Usare dati sintetici o esplicitamente autorizzati negli ambienti di sviluppo/test.
- Non attivare raccolta OSINT su fonti esterne finché policy, permessi, termini e autorizzazioni non sono verificati.
- Le decisioni aperte vengono risolte tramite ADR e benchmark, non tramite assunzioni nascoste.

## Decisioni tecniche ancora aperte

- Backend/framework finale e confini dei servizi.
- Broker durevole (NATS o RabbitMQ) e benchmark.
- Client Windows: WPF o WinUI 3 e versione .NET supportata.
- Provider KMS/HSM, TSA e modalità BYOK.
- RPO/RTO, SLO, retention numerica, quote, regioni e requisiti hardware.
- Catalogo iniziale dei moduli e fonti ammesse.
- Termini commerciali, prezzi, licenze e supporto.

## Prossimo lavoro tecnico

Dopo la revisione F0, iniziare F1 con una migrazione controllata dal prototipo SQLite verso PostgreSQL e una base di test. Non collegare o migrare dati utente reali senza piano di conversione, backup verificato e mapping esplicito dei record.
