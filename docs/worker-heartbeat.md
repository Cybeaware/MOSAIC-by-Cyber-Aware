# Worker agent: heartbeat e lease

Il worker invia heartbeat durante l'esecuzione di un modulo, non soltanto tra un job e l'altro.

Configurazione:
- `MOSAIC_WORKER_POLL_SECONDS`: polling tra 1 e 60 secondi (default 3).
- `MOSAIC_WORKER_HEARTBEAT_SECONDS`: heartbeat durante i job tra 5 e 60 secondi (default 30).

Il control plane considera scaduto un heartbeat dopo 120 secondi. Il valore predefinito di 30 secondi mantiene quindi un margine per ritardi temporanei di rete.

Il thread heartbeat usa una connessione HTTP separata e invia esclusivamente la chiamata autenticata di heartbeat. Le risposte 401/403 interrompono il rinnovo e impediscono al worker di dichiarare completato il job. Gli errori di rete temporanei vengono registrati senza includere contenuti di input o credenziali.

Questo meccanismo riduce i falsi timeout durante moduli lunghi; non sostituisce un protocollo di lease fencing lato database né garantisce l'interruzione immediata di un modulo già in esecuzione.

## Timeout locale del modulo

Il worker esegue ogni modulo allowlistato in un processo figlio isolato, usando il metodo multiprocessing `spawn`. Il valore `timeout_seconds` del job è applicato localmente e deve essere compreso tra 1 e 60 secondi. Alla scadenza il processo viene terminato (con fallback a kill) e il tentativo viene segnalato come fallito con un codice generico; non vengono registrati input o messaggi di eccezione. L'isolamento evita di lasciare un thread Python bloccato dopo un timeout.
