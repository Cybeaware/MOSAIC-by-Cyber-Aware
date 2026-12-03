# Sicurezza delle credenziali e recupero account

## Modifica della password

L'API PostgreSQL espone `POST /api/v1/auth/change-password`, accessibile solo con una sessione bearer valida e il contesto `X-MOSAIC-Installation-ID` corretto.

Il client deve inviare:
- `current_password`: password corrente;
- `new_password`: nuova password, minimo 12 e massimo 256 caratteri.

Il server:
1. blocca la riga della credenziale nell'ambito dell'installazione;
2. verifica la password corrente con Argon2id;
3. se l'account ha MFA attiva, richiede che la sessione corrente risulti MFA-verificata;
4. rifiuta il riutilizzo della password attuale e applica la policy;
5. aggiorna hash e timestamp della credenziale;
6. revoca tutte le sessioni attive dell'identità nell'installazione;
7. registra l'evento `auth.password_changed` nella catena Security Audit nella stessa transazione.

La risposta conferma il numero di sessioni revocate e segnala che è necessario autenticarsi di nuovo. Il token corrente diventa inutilizzabile subito dopo il commit.

## Recupero account

Sono disponibili registrazione, verifica email e recupero password tramite SMTP STARTTLS, descritti nella sezione dedicata in fondo a questo documento. Il provider deve essere configurato dal deployment owner: senza credenziali SMTP e URL pubblico HTTPS, le route che richiedono invio email falliscono in modo fail-closed con HTTP 503. Non esiste un endpoint di debug e i token non vengono mai restituiti al chiamante API o scritti nei log.

La perdita simultanea dell'autenticatore MFA e di tutti i codici di recupero resta soggetta a una procedura break-glass amministrativa non ancora implementata.

## Stato e limiti

Questa implementazione copre la modifica autenticata della password, non la registrazione pubblica, la verifica email, il recupero self-service, passkeys, OIDC, SAML o SCIM. La disponibilità dell'endpoint non rende MOSAIC pronto per l'esposizione pubblica: prima servono test end-to-end, provider di consegna, gestione chiavi/KMS e revisione indipendente.


## Enrollment TOTP e primo accesso amministrativo

Le route `/api/v1/auth/mfa/totp/status`, `/enroll` e `/verify` gestiscono la configurazione TOTP. Il segreto viene generato casualmente, cifrato AES-256-GCM con AAD legata a installazione/utente e restituito in chiaro una sola volta alla sessione autenticata; l'URI `otpauth://` viene mostrato solo nel flusso di enrollment. La verifica attiva il metodo solo dopo un codice valido e non riutilizzato; la sessione corrente viene marcata MFA-verificata.

Gli Owner/Admin senza MFA ricevono al primo login una sessione limitata alle sole route di enrollment TOTP. Le dipendenze API bloccano le altre funzioni finché MFA non è attiva. Questo evita il deadlock del primo accesso senza concedere una sessione operativa non protetta. Gli errori di verifica vengono persistiti; dopo 8 tentativi falliti il metodo pending viene bloccato per 15 minuti. La limitazione è per record MFA e non sostituisce rate limiting a livello IP/WAF.

La sostituzione del dispositivo tramite codici di recupero monouso è implementata. La disattivazione MFA e il reset amministrativo break-glass non sono ancora implementati. Non disabilitare manualmente MFA né cancellare le righe per recuperare un account senza una procedura approvata e auditata.


## Codici di recupero MFA

Al completamento dell'enrollment TOTP vengono generati 10 codici di recupero casuali monouso. Nel database viene conservato soltanto SHA-256 del codice; il valore in chiaro viene restituito una sola volta e mostrato al client per il salvataggio offline. Ogni codice è consumabile una sola volta con lock transazionale. I codici precedenti vengono revocati quando viene attivato un nuovo fattore TOTP.

Il login accetta in alternativa al TOTP un codice di recupero. Una sessione autenticata in questo modo è marcata `mfa_recovery_used` ed è limitata alle route TOTP di stato, enrollment e verifica: l'utente deve sostituire l'autenticatore prima di accedere alle funzioni operative. La nuova verifica genera un nuovo set di codici e revoca il precedente. I codici non sono recuperabili dall'API dopo la loro visualizzazione iniziale.

La perdita simultanea dell'autenticatore e di tutti i codici di recupero richiede ancora una procedura amministrativa break-glass, che deve essere progettata e testata prima dell'uso in produzione.


## Registrazione, verifica email e recupero password

La registrazione è disponibile su `POST /api/v1/auth/register` solo quando `MOSAIC_REGISTRATION_ENABLED=true` (default: `false`). Richiede l'ID installazione, nome visualizzato, email e password conforme alla policy. Crea un'identità `pending`, una credenziale Argon2id e un token di verifica monouso. **Non assegna automaticamente membership o accesso a indagini**: dopo la verifica email, l'utente deve ricevere e accettare un invito organizzativo valido.

La verifica usa `POST /api/v1/auth/verify-email`. Il token è generato con entropia crittografica, memorizzato soltanto come SHA-256, ha validità di 30 minuti ed è consumato con lock transazionale. Il login continua a rifiutare gli account non verificati. `POST /api/v1/auth/resend-verification` sostituisce e revoca i precedenti token pendenti.

Il recupero password usa `POST /api/v1/auth/password/forgot` e `POST /api/v1/auth/password/reset`. La risposta pubblica di richiesta è uniforme per account esistenti e inesistenti. Il token è monouso, scade dopo 30 minuti e viene salvato solo come digest. Il reset applica la policy password, aggiorna Argon2id, consuma il token, revoca gli altri token di reset e revoca tutte le sessioni attive. L'eventuale MFA rimane attiva e sarà richiesta al login successivo.

### Provider SMTP

Il backend supporta SMTP con STARTTLS e verifica TLS del certificato. Configurare tramite secret manager:
- `MOSAIC_EMAIL_SMTP_HOST`
- `MOSAIC_EMAIL_SMTP_PORT` (default 587)
- `MOSAIC_EMAIL_SMTP_USERNAME`
- `MOSAIC_EMAIL_SMTP_PASSWORD`
- `MOSAIC_EMAIL_FROM`
- `MOSAIC_PUBLIC_APP_URL` (HTTPS obbligatorio fuori da localhost)

Non viene fornito un provider preconfigurato né un fallback che restituisca i token via API. Se le variabili non sono configurate, le operazioni che richiedono email falliscono con HTTP 503 prima di creare nuovi token. Gli errori transitori di consegna non vengono esposti all'utente né registrano destinatario/token nei log; è possibile richiedere un nuovo invio. La consegna viene eseguita tramite BackgroundTasks nel processo API dopo la risposta HTTP. Non è una coda durevole: un arresto improvviso del processo può perdere l'invio, anche se il token è già persistito. Per carichi elevati o requisiti di consegna garantita va spostata su outbox/worker con retry e osservabilità dedicati.

Gli endpoint pubblici applicano rate limiting persistente per installazione, indirizzo/subject e IP. La registrazione è opt-in e resta disabilitata per impostazione predefinita. Le risposte di registrazione, reinvio e richiesta reset non confermano se un indirizzo è registrato. Le operazioni sono tenant-scoped con RLS FORCE.

### Limiti e verifiche richieste

- Il provider SMTP deve essere configurato e collaudato dal deployment owner: nessuna credenziale reale è inclusa nel repository.
- Il link email contiene il token nel fragment URL (non viene inviato nella richiesta HTTP); il client lo rimuove dalla barra indirizzi subito dopo averlo letto. Evitare comunque analytics di terze parti sulla pagina di autenticazione.
- Non è ancora implementata una verifica DNS del dominio mittente (SPF/DKIM/DMARC) né un provider API dedicato.
- Le suite CI verificano schema, contratti, migrazioni e build, ma occorrono test end-to-end con SMTP sandbox per deliverability, link, rate limiting, concorrenza, riuso/scadenza token e revoca sessioni.
