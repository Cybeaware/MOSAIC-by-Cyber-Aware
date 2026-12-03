# MOSAIC PostgreSQL API v1 — alpha controllata

La nuova API PostgreSQL è un entrypoint separato dal prototipo SQLite:
- Prototipo esistente: `uvicorn app.main:app --reload`
- API PostgreSQL: `uvicorn app.postgres_main:app --reload`

Il client desktop/web non deve connettersi direttamente al database. L'API usa PostgreSQL e imposta il contesto RLS `mosaic.installation_id` per transazione.

## Configurazione

Impostare tramite variabili d'ambiente o secret manager:
- `MOSAIC_DATABASE_URL`: connessione PostgreSQL
- `MOSAIC_AUTH_RATE_LIMIT_PEPPER`: segreto casuale di almeno 32 caratteri, per HMAC dei contatori anti brute-force
- `MOSAIC_MFA_ENCRYPTION_KEY`: chiave AES-256 URL-safe Base64 che decodifica in 32 byte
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
- MFA TOTP è supportata per login; flussi di recupero e rotazione chiavi richiedono ulteriori implementazioni e test.
- Il filesystem locale non equivale ancora allo storage S3-compatible previsto.
- Non usare dati investigativi reali né esporre questa API su Internet prima di threat review, test di sicurezza e hardening.
