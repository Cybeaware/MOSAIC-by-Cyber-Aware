# PostgreSQL foundation (F1 — in progress)

Questa cartella contiene la prima base di migrazione verso PostgreSQL. Non sostituisce ancora il backend prototipale SQLite e non rende MOSAIC pronta per produzione.

## Preparazione locale

1. Installare Docker Desktop.
2. Nella root del repository creare un file `.env` non versionato con `POSTGRES_PASSWORD` valorizzata con una password locale robusta.
3. Avviare il database: `docker compose up -d postgres`.
4. Creare un ambiente Python e installare `backend/requirements.txt`.
5. Impostare `MOSAIC_DATABASE_URL` con una connessione PostgreSQL locale.
6. Da `backend`, eseguire `alembic upgrade head`.

## Modello iniziale

La migrazione iniziale crea tutti i 12 schemi logici approvati; in questa prima fase solo `identity` e `organizations` contengono tabelle. Le tabelle iniziali sono:
- `organizations.installations`
- `organizations.organizations`
- `identity.users`
- `identity.user_emails`
- `organizations.memberships`

Le chiavi primarie sono UUIDv7; i timestamp sono timezone-aware. I vincoli composti impediscono di associare una membership a un utente/organizzazione appartenenti a installazioni diverse.

## RLS

Le policy usano il parametro transaction-local `mosaic.installation_id`. Il valore deve essere impostato dal backend solo dopo autenticazione e autorizzazione. Non accettare il valore direttamente dal client.

**Attenzione:** il ruolo che esegue le migrazioni è proprietario delle tabelle. Per l'esercizio reale dell'applicazione deve essere creato un ruolo runtime distinto, non-owner, con privilegi minimi e senza capacità di bypass RLS. Il template iniziale per il ruolo runtime è `backend/sql/provision-runtime-role.sql`. Va eseguito da un amministratore DB con password passata tramite variabile psql. I test RLS end-to-end con questo ruolo sono ancora da completare.

## Stato e limiti

- Migrazione iniziale scritta, non ancora eseguita in ambiente di test.
- Nessun endpoint di login o registrazione è ancora collegato a questi modelli.
- Il vecchio backend SQLite resta l'entrypoint usato dal prototipo finché non viene completata la migrazione verticale.
- Nessun dato reale deve essere migrato prima di backup, mapping, verifica e piano di rollback.
- Non usare questa base in produzione.
