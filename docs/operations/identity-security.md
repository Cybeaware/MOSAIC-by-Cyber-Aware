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

## Recupero account: non ancora abilitato

Il recupero password tramite email non deve essere esposto finché non sono disponibili:
- un provider email configurato e verificato;
- token casuali monouso con scadenza, digest persistito e invalidazione atomica;
- risposte pubbliche uniformi che non rivelino se un indirizzo è registrato;
- limiti di frequenza per indirizzo, IP e installazione;
- revoca di tutte le sessioni e audit della procedura;
- test d'integrazione per riuso, scadenza, concorrenza, enumerazione e invio.

Il modello `UserRecoveryEvent` esiste come base di audit, ma non costituisce da solo un flusso di recupero. Non restituire mai token di recupero al chiamante API, non registrarli nei log e non usare un endpoint di debug per simulare l'invio. Fino all'integrazione del provider, gli account senza accesso devono essere recuperati tramite una procedura amministrativa locale, documentata e con doppio controllo prima di ambienti sensibili.

## Stato e limiti

Questa implementazione copre la modifica autenticata della password, non la registrazione pubblica, la verifica email, il recupero self-service, passkeys, OIDC, SAML o SCIM. La disponibilità dell'endpoint non rende MOSAIC pronto per l'esposizione pubblica: prima servono test end-to-end, provider di consegna, gestione chiavi/KMS e revisione indipendente.


## Enrollment TOTP e primo accesso amministrativo

Le route `/api/v1/auth/mfa/totp/status`, `/enroll` e `/verify` gestiscono la configurazione TOTP. Il segreto viene generato casualmente, cifrato AES-256-GCM con AAD legata a installazione/utente e restituito in chiaro una sola volta alla sessione autenticata; l'URI `otpauth://` viene mostrato solo nel flusso di enrollment. La verifica attiva il metodo solo dopo un codice valido e non riutilizzato; la sessione corrente viene marcata MFA-verificata.

Gli Owner/Admin senza MFA ricevono al primo login una sessione limitata alle sole route di enrollment TOTP. Le dipendenze API bloccano le altre funzioni finché MFA non è attiva. Questo evita il deadlock del primo accesso senza concedere una sessione operativa non protetta. Gli errori di verifica vengono persistiti; dopo 8 tentativi falliti il metodo pending viene bloccato per 15 minuti. La limitazione è per record MFA e non sostituisce rate limiting a livello IP/WAF.

La gestione di perdita del dispositivo, recovery codes, disattivazione MFA e reset amministrativo controllato non è ancora implementata. Non disabilitare manualmente MFA né cancellare le righe per recuperare un account senza una procedura approvata e auditata.


## Codici di recupero MFA

Al completamento dell'enrollment TOTP vengono generati 10 codici di recupero casuali monouso. Nel database viene conservato soltanto SHA-256 del codice; il valore in chiaro viene restituito una sola volta e mostrato al client per il salvataggio offline. Ogni codice è consumabile una sola volta con lock transazionale. I codici precedenti vengono revocati quando viene attivato un nuovo fattore TOTP.

Il login accetta in alternativa al TOTP un codice di recupero. Una sessione autenticata in questo modo è marcata `mfa_recovery_used` ed è limitata alle route TOTP di stato, enrollment e verifica: l'utente deve sostituire l'autenticatore prima di accedere alle funzioni operative. La nuova verifica genera un nuovo set di codici e revoca il precedente. I codici non sono recuperabili dall'API dopo la loro visualizzazione iniziale.

La perdita simultanea dell'autenticatore e di tutti i codici di recupero richiede ancora una procedura amministrativa break-glass, che deve essere progettata e testata prima dell'uso in produzione.
