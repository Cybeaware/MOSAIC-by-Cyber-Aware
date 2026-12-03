# ADR-0007 — Inviti alla collaborazione investigativa

**Stato:** PROPOSTA tecnica implementata in alpha, da approvare prima di uso produttivo.  
**Decisioni di origine correlate:** sezioni 5, 6, 7, 15 e D-005.

## Contesto

La specifica richiede inviti con sponsor, scope, durata e revoca; nessuna condivisione implicita; un Owner per indagine; RBAC/ABAC server-side; audit.

## Proposta alpha

1. Un invito è legato a una sola installazione, organizzazione, indagine e identità destinataria.
2. Nella prima alpha il destinatario deve già avere un account attivo, email verificata e membership attiva nella stessa organizzazione. L'invito non crea account e non effettua condivisione inter-organizzazione.
3. Il token è generato con CSPRNG, mostrato una sola volta e persistito esclusivamente come SHA-256. È utilizzabile solo dall'identità destinataria.
4. La scadenza dell'invito coincide nella prima alpha con la scadenza dell'accesso del partecipante. L'Owner/Admin sceglie esplicitamente la data e ora.
5. Owner e Admin con MFA possono invitare; soltanto Owner può assegnare il ruolo Admin.
6. Accettazione richiede autenticazione dell'identità destinataria, token valido, invito non revocato, scadenza futura e membership ancora attiva.
7. Revoca è immediata lato server e non cancella la registrazione dell'invito.
8. Il trasferimento ownership può essere eseguito soltanto dall'Owner verso un partecipante attivo; è transazionale e registrato. Nella prima alpha l'ex Owner diventa Admin.

## Perimetro e limiti

- Invito trasmesso manualmente tramite canale sicuro; provider email/notification non implementato.
- Destinatari esterni all'organizzazione non sono supportati da questo flusso. Il cross-org sharing richiede un workflow esplicito separato.
- L'ex Owner che diventa Admin è una scelta PROPOSTA: alternative da valutare sono Operator o ruolo selezionato/approvato.
- Durata e retention degli inviti devono essere coordinate con la futura policy privacy/retention.
- Eventuali inviti con accesso ad allegati/classificazioni elevate richiedono approvazione di policy e test dedicati.

## Test richiesti

- token casuale non riutilizzabile da altro utente;
- token scaduto/revocato rifiutato;
- membership revocata/scaduta tra emissione e accettazione rifiuta l'accesso;
- replay del token dopo accettazione rifiutato;
- Admin non può trasferire ownership né assegnare un altro Owner;
- trasferimenti concorrenti serializzati e mantengono un solo Owner attivo;
- revoca membership/partecipante impedisce immediatamente gli accessi successivi.

## Conseguenze

Il flusso iniziale è utilizzabile in ambiente controllato con account preesistenti. Non equivale a un sistema completo di inviti, provisioning utenti, federazione o condivisione cross-org.
