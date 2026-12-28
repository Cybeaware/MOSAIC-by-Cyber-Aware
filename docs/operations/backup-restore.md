# MOSAIC — Runbook backup, verifica e restore PostgreSQL

**Stato:** procedura operativa proposta per ambienti controllati. Non costituisce prova di disaster recovery né certificazione. RPO/RTO, frequenza, retention, regioni, cifratura e responsabilità operative sono ancora **APERTO**.

## 1. Principi obbligatori

- Backup PostgreSQL e backup/versioning dello storage evidenze sono due flussi distinti: un dump DB non contiene i byte degli oggetti S3/filesystem.
- Usare un account/ruolo backup separato, privilegiato solo quanto necessario, credenziali temporanee e archivio cifrato/immutabile gestito fuori dal database.
- Conservare copie indipendenti, idealmente in account/progetto e regione separati; testare periodicamente il recupero.
- Non ripristinare mai sopra l'unico database operativo come prima prova. Eseguire il primo restore in un database/ambiente isolato.
- Non considerare un digest corretto come prova di autenticità o completezza.
- Non includere password, token o chiavi nei comandi, manifest o log.

## 2. Creazione manuale di un dump PostgreSQL

Eseguire da un host amministrativo controllato con client PostgreSQL compatibile con il server:

```bash
umask 077
export PGHOST="<db-host>"
export PGPORT="5432"
export PGUSER="<backup-role>"
export PGDATABASE="<mosaic-db>"
export PGPASSFILE="<path-to-protected-pgpass>"
pg_dump --format=custom --no-owner --no-acl --file="mosaic-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Usare TLS con verifica del certificato e il metodo di autenticazione previsto dall'ambiente. Non inserire password in chiaro nella command line. Conservare il dump in un volume temporaneo protetto e trasferirlo subito all'archivio backup cifrato approvato.

Il comando sopra è manuale: **non esiste ancora uno scheduler/servizio backup automatico MOSAIC**.

## 3. Generare e verificare il manifest locale

Dalla directory `backend`, con `pg_restore` installato:

```bash
python -m app.operations.backup_artifact create-manifest \
  --backup "<path-to-dump>" \
  --output "<path-to-dump.manifest.json>" \
  --installation-id "<installation-uuid>"

python -m app.operations.backup_artifact verify \
  --manifest "<path-to-dump.manifest.json>" \
  --backup "<path-to-dump>" \
  --installation-id "<expected-installation-uuid>"
```

Il comando controlla che `pg_restore --list` riconosca l'archivio custom, calcola SHA-256 in streaming e confronta dimensione e digest durante la verifica. Il parametro `--installation-id` è obbligatorio anche in verifica: il manifest viene rifiutato se il suo installation ID non coincide con quello atteso dall'operatore (confronto UUID normalizzato). Il manifest prodotto non è firmato: per uso reale va firmato o autenticato con un sistema KMS/HSM e conservato separatamente dal dump. Un manifest e un dump modificabili dallo stesso attore non costituiscono una radice di fiducia.

Ulteriori protezioni del verificatore:
- valida schema, UUID installazione, timestamp con fuso, nome file, dimensione positiva e SHA-256 esadecimale prima di confrontare i byte;
- richiede che il nome dell'artefatto corrisponda al file verificato e rifiuta metadati di firma non supportati (non simula una verifica crittografica);
- rifiuta symlink per input/output, impedisce che il manifest sovrascriva il dump e pubblica il JSON con file temporaneo esclusivo, permessi restrittivi e sostituzione atomica;
- il manifest resta non firmato: la protezione del file temporaneo e il digest non sostituiscono una firma autenticata o una copia immutabile indipendente.

## 4. Storage evidenze

Il dump PostgreSQL contiene riferimenti, hash, version ID e metadati, non i file evidenza. Configurare separatamente:
- S3-compatible: versioning abilitato e replica/copia verso un account o bucket indipendente; conservare le versioni esatte referenziate da `EvidenceFile`;
- filesystem: snapshot/backup coerente del volume con permessi, ACL e metadati; non copiare mentre sono in corso upload se non si usa uno snapshot consistente.

Prima del rilascio, definire e testare Object Lock/WORM, retention, cifratura, gestione chiavi, separazione credenziali e restore delle versioni. Non sono attualmente configurati o verificati dal codice.

Dopo il ripristino DB e storage, eseguire il report read-only:
```bash
python -m app.security.storage_reconciliation --installation-id "<installation-uuid>"
```
Il report confronta inventario e riferimenti e ricalcola i digest dei contenuti disponibili in streaming. La verifica dei file referenziati applica limiti di 1 GiB per oggetto e 5 GiB complessivi condivisi tra filesystem e S3 per esecuzione: oltre tali soglie non presenta digest parziali come verifiche, segnala il superamento e mantiene il gate in revisione. Il provider filesystem interrompe l'inventario e rifiuta la lettura in presenza di symlink o file non regolari; controlla inoltre che il file non sia stato sostituito tra verifica del percorso e apertura. Per S3, chiavi fuori prefisso, VersionId assenti/null e metadati di inventario non validi interrompono la scansione. Segnala anche versioni duplicate restituite dal provider, incluse quelle con metadati in conflitto; qualunque duplicato impedisce lo stato `ok` e richiede verifica amministrativa. Qualsiasi stato diverso da `ok` richiede revisione prima di riaprire l'installazione. La ripetizione idempotente del recupero di un oggetto orfano viene accettata soltanto se l'evento di custodia è unico, la hash-chain è integra e i dettagli dell'evento (sorgente e relativo SHA-256, chiave/provider/versione storage, digest/dimensione output, tool/versione/configurazione e attestazione runner) coincidono con l'intento immutabile e con i record già registrati.

## 5. Restore controllato in ambiente isolato

1. Creare un nuovo database vuoto isolato con accesso di rete limitato e senza credenziali di produzione per le applicazioni.
2. Verificare hash e manifest del dump.
3. Ispezionare l'archivio con `pg_restore --list`.
4. Ripristinare nel database isolato con un ruolo amministrativo dedicato:
   ```bash
   pg_restore --exit-on-error --no-owner --no-acl --dbname="<isolated-restore-db>" "<path-to-dump>"
   ```
5. Applicare la procedura migrazioni prevista per la versione del codice che si intende ripristinare; non applicare automaticamente migrazioni da una versione più nuova senza change review.
6. Verificare schema, conteggi, vincoli, RLS/ FORCE RLS, policy tenant, ruoli runtime e accesso negato cross-tenant.
7. Ripristinare le versioni storage indipendentemente e verificare che gli oggetti referenziati esistano.
8. Eseguire il gate post-restore completo (sezione 6), che confronta deletion registry/legal hold e avvia anche la riconciliazione storage read-only. Eseguire separatamente il comando storage con `--inspect-orphans` solo se serve analizzare il contenuto degli oggetti orfani. Registrare risultati, eccezioni e approvazioni. L'inventario S3 interrompe la scansione se il provider restituisce chiavi fuori dal prefisso dell'installazione, chiavi malformate, VersionId assenti/null o metadati di dimensione/data non validi: in questi casi il report non deve essere considerato completo.
9. Prima di un eventuale cutover, verificare che il database sia stato ripristinato con la versione del codice e le migrazioni compatibili, eseguire una revisione formale del restore e un piano di rollback. Il cutover non è automatizzato da questo runbook.

## 6. Registro cancellazioni e legal hold

Le policy retention, i legal hold e il deletion registry MOSAIC sono attualmente registrati nel database, ma il worker che esegue la cancellazione fisica non è implementato. Di conseguenza:
- un restore può reintrodurre record che erano stati cancellati dopo il backup;
- non esiste ancora un processo automatico che riapplichi le cancellazioni pendenti dopo il restore;
- non dichiarare completata una cancellazione fisica solo perché esiste una voce nel registry.

Prima di rendere nuovamente accessibile un restore, confrontare il deletion registry con le richieste di cancellazione esterne/indipendenti e i legal hold. È stato aggiunto un gate read-only che confronta il database ripristinato con un export JSON custodito fuori dal backup:

```bash
python -m app.operations.post_restore_gate \\
  --installation-id "<installation-uuid>" \\
  --external-registry "<path-to-protected-registry-export.json>" \\
  --backup-manifest "<path-to-dump.manifest.json>" \\
  --backup "<path-to-dump-effettivamente-ripristinato>"
```

Formato minimo dell'export indipendente:

```json
{
  "format": "mosaic-deletion-registry-export-v1",
  "installation_id": "123e4567-e89b-42d3-a456-426614174000",
  "exported_at": "2026-12-03T12:00:00+00:00",
  "entries": [
    {
      "id": "123e4567-e89b-42d3-a456-426614174001",
      "target_type": "evidence",
      "target_id": "123e4567-e89b-42d3-a456-426614174002",
      "scope_id": null,
      "status": "pending"
    }
  ],
  "active_legal_holds": [
    {
      "id": "123e4567-e89b-42d3-a456-426614174003",
      "scope_type": "resource",
      "scope_id": "123e4567-e89b-42d3-a456-426614174002"
    }
  ]
}
```

Prima di interrogare il database, il comando verifica anche il manifest e l'archivio PostgreSQL effettivamente ripristinato usando lo stesso Installation ID obbligatorio; digest, dimensione e riconoscimento pg_restore devono risultare verificati, altrimenti il gate viene bloccato. Il file passato con `--backup` deve essere esattamente l'artefatto da cui è stato effettuato il restore. Il gate verifica che il record dell'installazione richiesta esista nel database ripristinato e che lo snapshot appartenga alla stessa installazione; confronta inoltre ID/stato/identità delle richieste e presenza dei legal hold attivi, segnalando record mancanti o divergenze. Se il record Installation non è presente o non è verificabile, il gate blocca il restore. Verifica inoltre che la tabella `alembic_version` del database ripristinato coincida esattamente con gli head delle migrazioni inclusi nel codice in esecuzione. Gli ID revisione Alembic devono restare entro 32 caratteri, limite predefinito della colonna PostgreSQL `alembic_version.version_num`; il test `test_all_alembic_revision_ids_fit_postgresql_version_column` protegge questo vincolo. Gli identificativi lunghi delle revisioni 0029 e 0032–0034 sono stati compattati, aggiornando anche i collegamenti `down_revision`. Revisioni mancanti, inattese, duplicate o impossibili da leggere bloccano il gate: non vengono applicate migrazioni automaticamente. Dopo aver chiuso la sessione DB usata per il registro, invoca anche `reconcile_installation` in modalità read-only: confronta i riferimenti `EvidenceFile` con le versioni visibili nei provider e ricalcola i digest dei contenuti disponibili. Provider non raggiungibili, inventari incompleti, oggetti/versioni mancanti, versioni duplicate, mismatch di digest/dimensione o intenti non riconciliati bloccano il gate. Anche una versione schema non allineata al codice o non verificabile blocca il gate. Non viene eseguito `--inspect-orphans`, quindi il gate non legge il contenuto degli oggetti orfani. Rifiuta inoltre record non-oggetto, UUID non validi e ID duplicati sia nello snapshot esterno sia nei record letti dal database ripristinato, evitando che un dizionario di confronto sovrascriva silenziosamente una voce. Exit code `2` indica blocco/errore (inclusa riconciliazione storage non pulita); exit code `3` indica nessuna divergenza rilevata nei registri e nello storage, ma revisione umana ancora necessaria. Non esiste un esito che autorizzi automaticamente il cutover. Il parser rifiuta inoltre file symlink/non regolari, snapshot oltre 10 MiB, target type o stati non ammessi e timestamp privi di fuso orario.

Lo snapshot deve essere prodotto da un sistema indipendente, allineato temporalmente al backup e conservato in un archivio autenticato e protetto da modifiche. Il comando non verifica firme, non cancella dati e non modifica il database. Non sostituisce un registro esterno già operativo: la sua generazione, firma, custodia e riconciliazione con le richieste legali restano responsabilità da implementare e validare.

## 7. Evidenze da conservare

Per ogni prova di backup/restore registrare: installation ID, ambiente, versione MOSAIC, versione PostgreSQL/client, timestamp UTC, ID backup, digest, posizione protetta del manifest, esito `pg_restore --list`, esito restore, controlli RLS, esito riconciliazione storage, tempi effettivi, eccezioni, operatore e approvatore.

**Non dichiarare RPO/RTO raggiunti** finché non sono stati definiti formalmente e misurati con prove end-to-end ripetibili.
