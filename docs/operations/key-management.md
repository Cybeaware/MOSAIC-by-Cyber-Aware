# Gestione e rotazione delle chiavi MOSAIC

**Stato:** runbook operativo per i keyring applicativi. Non è una procedura certificata né un'integrazione KMS/HSM.

## 1. Regole non negoziabili

- Non inserire mai chiavi reali in Git, ticket, chat, log, report CI o file \`.env\` committati.
- Distribuire i segreti tramite un secret manager approvato e identità di workload con privilegi minimi. Le variabili d'ambiente sono il meccanismo applicativo attuale, non un vault né un HSM.
- Usare key ID immutabili, univoci e mai riutilizzati. Non sovrascrivere il valore di una chiave esistente mantenendone lo stesso ID.
- Conservare le chiavi storiche necessarie alla decifratura/verifica. Non rimuovere una chiave senza inventario dei dati che la usano.
- Eseguire rotazioni in change window, con operatore e approvatore distinti. La doppia approvazione è una procedura organizzativa: non è ancora imposta da un workflow applicativo.
- Un test crittografico riuscito non prova la sicurezza del secret manager, il backup delle chiavi, il ripristino o l'integrità dei dati reali.

## 2. Diagnostica prima e dopo la modifica

Da \`backend\`, con il set completo di variabili iniettate dal secret manager:

\`\`\`bash
python -m app.operations.keyring_diagnostics
\`\`\`

Il comando non muta database o keyring. Esegue:
- controllo di corrispondenza tra ogni chiave privata Ed25519 e la relativa chiave pubblica;
- controllo della presenza dell'ID Ed25519 attivo;
- prova firma/verifica Ed25519;
- round-trip AES-256-GCM MFA con un segreto TOTP sintetico in memoria.

Richiedere exit code \`0\` e \`status: ok\`. Exit code \`2\` blocca la rotazione. Il report non contiene materiale segreto. La diagnostica non verifica che tutte le righe MFA persistenti siano decifrabili: questo richiede una futura scansione controllata dei ciphertext effettivi.

## 3. Rotazione chiavi MFA AES-256-GCM

Variabili:
- \`MOSAIC_MFA_KEYRING\`: JSON con tutti i key ID e le rispettive chiavi AES-256 Base64 URL-safe da 32 byte.
- \`MOSAIC_MFA_ACTIVE_KEY_ID\`: ID usato per le nuove cifrature.
- \`MOSAIC_MFA_ENCRYPTION_KEY\`: chiave legacy per ciphertext precedenti al formato versionato.

Procedura:
1. Inventariare tutti i key ID attualmente distribuiti e conservare in backup protetto il materiale necessario.
2. Generare la nuova chiave AES-256 nel sistema di gestione segreti approvato; non generarla in un commit o nel repository.
3. Aggiungere la nuova chiave al keyring senza rimuovere quelle precedenti.
4. Impostare il nuovo \`MOSAIC_MFA_ACTIVE_KEY_ID\` e distribuire in modo atomico le stesse versioni di keyring a tutte le repliche API che devono cifrare/decifrare.
5. Eseguire la diagnostica su ogni deployment/ambiente e verificare login MFA sintetico in ambiente di test.
6. Osservare errori di decifratura e autenticazione prima di completare la change.

**Limite attuale:** MOSAIC non ha ancora un processo di re-cifratura dei segreti MFA esistenti. I ciphertext versionati richiedono la chiave identificata nel loro header; i ciphertext legacy richiedono \`MOSAIC_MFA_ENCRYPTION_KEY\`. Quindi tutte le chiavi storiche vanno mantenute. Non dismettere la chiave legacy e non rimuovere un vecchio ID finché un processo di migrazione verificato non dimostri che nessun record lo usa più.

## 4. Rotazione chiavi Ed25519 Audit

Variabili:
- \`MOSAIC_AUDIT_SIGNING_KEYRING\`: key ID -> chiave privata Ed25519 raw 32 byte Base64 URL-safe.
- \`MOSAIC_AUDIT_VERIFY_KEYRING\`: stesso key ID -> chiave pubblica Ed25519 raw 32 byte Base64 URL-safe.
- \`MOSAIC_AUDIT_ACTIVE_KEY_ID\`: ID usato per i nuovi checkpoint.
- \`MOSAIC_AUDIT_KEY_ID\`, \`MOSAIC_AUDIT_SIGNING_KEY\`, \`MOSAIC_AUDIT_VERIFY_KEY\`: configurazione legacy per checkpoint anteriori alla migrazione 0024 con \`signing_key_id = NULL\`.

Procedura:
1. Generare una nuova coppia Ed25519 nel sistema approvato, mantenendo la chiave privata fuori dai sistemi che non devono firmare.
2. Aggiungere il nuovo ID e la chiave privata nel keyring di firma; aggiungere la corrispondente pubblica nel keyring di verifica.
3. Mantenere tutte le chiavi pubbliche storiche, con i rispettivi ID.
4. Eseguire la diagnostica e verificare la corrispondenza di tutte le coppie.
5. Cambiare \`MOSAIC_AUDIT_ACTIVE_KEY_ID\` al nuovo ID in modo coordinato tra API e scheduler.
6. Creare un checkpoint sintetico in ambiente di test, verificarlo e verificare anche checkpoint firmati con chiavi precedenti.
7. Monitorare gli esiti di verifica e conservare la chiave pubblica storica per tutto il periodo in cui i checkpoint associati devono essere verificabili.

La verifica usa il \`signing_key_id\` registrato nel checkpoint. Un ID mancante o una chiave pubblica non disponibile produce verifica negativa/fail-closed. I checkpoint storici con ID nullo continuano a usare la sola configurazione legacy: non rimuovere le variabili legacy finché esistono checkpoint di quel tipo.

## 5. Rollback e incidente

- Se la diagnostica fallisce prima del cambio, non distribuire la nuova configurazione.
- Se il problema emerge dopo il cambio, ripristinare il precedente ID attivo solo se la relativa chiave è ancora presente e valida; non sovrascrivere o eliminare la nuova chiave.
- Se un key ID è stato distribuito con materiale errato, trattarlo come compromesso/inutilizzabile: non riutilizzare quell'ID per materiale diverso.
- Se una chiave è persa, non sostituirla con una chiave diversa sotto lo stesso ID. La decifratura MFA e la verifica delle firme storiche possono restare impossibili.
- Registrare change ID, operatori, approvatore, key ID (mai il valore), timestamp UTC, esiti diagnostici e piano di rollback in un audit esterno protetto.

## 6. Gap da chiudere prima della produzione

- Integrazione KMS/HSM reale con operazioni di sign/decrypt non esportabili, policy IAM, key versioning e audit provider.
- Distribuzione e rotazione orchestrate, approvazione a doppio controllo e segregazione dei compiti.
- Backup/escrow e prove di recovery delle chiavi, con accesso break-glass controllato.
- Re-cifratura MFA in batch con checkpoint transazionali, report di copertura, gestione errori e rollback.
- Inventario dei riferimenti a ogni key ID e blocco automatico della dismissione se ancora in uso.
- Test di ripristino completi e verifica indipendente delle chiavi pubbliche storiche.
- Protezione da esposizione dei segreti tramite process environment, crash dump, diagnostica e strumenti di osservabilità.

Finché questi gap non sono chiusi e verificati, i keyring applicativi costituiscono una base tecnica per la rotazione manuale controllata, non una soluzione completa di key management enterprise.


## Inventario MFA prima della rotazione

Prima di rimuovere o disattivare una chiave MFA storica, eseguire l'inventario
read-only per ogni installazione autorizzata:

```bash
cd backend
python -m app.operations.mfa_key_inventory --installation-id <INSTALLATION_UUID>
```

Il comando richiede un installation ID esplicito, usa il contesto tenant/RLS
e restituisce soltanto conteggi aggregati per key ID, record legacy e record
malformati. Non decifra né modifica i segreti e non attraversa altre
installazioni.

Criteri operativi:
- ogni key ID con conteggio maggiore di zero deve restare disponibile;
- i record legacy richiedono ancora `MOSAIC_MFA_ENCRYPTION_KEY`;
- record malformati bloccano la preparazione alla rotazione e richiedono
  indagine controllata;
- un inventario senza record per una chiave non autorizza da solo la sua
  distruzione: verificare backup, repliche, restore point e copie offline;
- non è ancora implementata la ricifratura automatica o una procedura di
  eliminazione sicura delle chiavi.

L'inventario è una fotografia al momento della lettura: sospendere le
operazioni di rotazione concorrenti e ripeterlo prima della dismissione.


## Rotazione controllata dei segreti MFA

È disponibile un comando batch con modalità dry-run predefinita:

```bash
cd backend
python -m app.operations.mfa_key_rotation --installation-id <INSTALLATION_UUID> --limit 250
```

Per applicare realmente la ricifratura occorre aggiungere esplicitamente
`--apply`. Il comando richiede un keyring MFA valido con chiave attiva,
opera su una sola installazione tramite RLS, processa al massimo 250 record
e usa una transazione unica. I record già cifrati con la chiave attiva vengono
saltati; gli altri vengono decifrati usando la chiave storica/legacy e
ricifrati con la chiave attiva. Ogni nuovo ciphertext viene verificato prima
della sostituzione. Un errore annulla il batch.

Un batch applicato registra un evento append-only
`security.mfa_key_rotation` nella catena Security Audit. Il comando non
stampa né esporta segreti.

Esempio di applicazione esplicita:

```bash
python -m app.operations.mfa_key_rotation --installation-id <INSTALLATION_UUID> --limit 250 --apply
```

Ripetere il comando per i batch successivi. Prima dell'esecuzione:
1. verificare backup e possibilità di ripristino;
2. configurare nel keyring tutte le chiavi storiche ancora necessarie;
3. eseguire inventario e dry-run;
4. pianificare una finestra controllata e impedire rotazioni concorrenti;
5. dopo i batch, ripetere inventario e test di autenticazione MFA.

Il comando non elimina né disattiva chiavi. Non sostituisce un processo KMS/HSM,
non garantisce la ricifratura di backup o repliche e non autorizza la
distruzione delle chiavi storiche. La verifica operativa in ambiente reale
resta obbligatoria.
