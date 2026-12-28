# Esecuzione containerizzata dei moduli MOSAIC

Questa immagine è un runtime separato per i moduli locali allowlist. Non contiene API,
credenziali worker, client DB, storage o tool di amministrazione.

## Build

Dalla directory `backend`:

```bash
docker build --pull -f Dockerfile.module-runner -t mosaic-module-runner:1.0.0 .
```

Configurare il worker con `MOSAIC_MODULE_EXECUTION_MODE=container` e
`MOSAIC_MODULE_RUNNER_IMAGE=mosaic-module-runner:1.0.0`. L'immagine deve essere
precaricata sul nodo worker: il runner usa `--pull=never` e fallisce se non è disponibile.

Quando si registra il worker, aggiungere `module_container_runtime` a
`capabilities.capabilities` **solo** se il worker è configurato con
`MOSAIC_MODULE_EXECUTION_MODE=container`, Docker è disponibile e l'immagine
runner è già stata verificata sul nodo. L'orchestrator rifiuta l'assegnazione di
un modulo con `isolation_required=true` se questa capability non è dichiarata.
La capability è una dichiarazione amministrativa del nodo, non una prova remota
che Docker sia integro: il controllo operativo del runtime resta necessario.

## Barriere applicate dal worker

- rete disabilitata (`--network=none`);
- filesystem root in sola lettura;
- nessuna capability Linux e `no-new-privileges`;
- utente non-root UID/GID 65532;
- limiti CPU, memoria e processi;
- solo `/tmp` temporaneo, non eseguibile e limitato;
- nessun mount host, socket Docker o credenziale del control plane nel container;
- input/output JSON via stdin/stdout, non negli argomenti del processo.
- nome univoco per ogni container e rimozione forzata (`docker rm --force`) nel blocco di cleanup del worker, anche quando il client Docker va in timeout.

L'immagine contiene soltanto il runner e i moduli allowlist. Il worker mantiene il controllo
del lease e comunica con il control plane fuori dal container.

## Limiti e requisiti operativi

Questa è una prima barriera containerizzata, non una garanzia assoluta contro vulnerabilità
del kernel/runtime. In produzione usare un host dedicato/aggiornato, rootless Docker o un
runtime equivalente, profili seccomp/AppArmor/SELinux, immagini immutabili verificate
tramite digest e monitoraggio. Non montare mai `/var/run/docker.sock` nel container modulo.

La modalità predefinita resta `process` per mantenere compatibilità con installazioni locali.
Per ambienti che richiedono isolamento containerizzato, impostare esplicitamente la modalità
`container`: se Docker o l'immagine non sono disponibili, il job fallisce senza ripiego
automatico sul processo locale. In caso di timeout il worker tenta anche la rimozione forzata
del container nominato. Se il cleanup restituisce un errore, va in timeout o non è disponibile,
il worker emette un messaggio diagnostico sintetico su stderr senza riportare l'output del daemon
o dettagli potenzialmente sensibili. La pulizia non è comunque garantita se il daemon Docker non
risponde: il nodo richiede riconciliazione operativa dei container residui.
