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
