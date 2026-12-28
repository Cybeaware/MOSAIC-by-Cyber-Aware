# Modulo fixture.url_inspect

**Versione:** 1.0.0  
**Stato:** modulo alpha locale, non una fonte OSINT remota.

## Scopo

Analizza la struttura di un URL fornito manualmente dall'operatore. Non visita il sito, non effettua richieste HTTP/HTTPS, non risolve DNS e non apre socket. Il modulo è quindi utilizzabile nei test e nelle installazioni alpha senza abilitare egress di rete.

## Input e output

Input: un oggetto JSON con il solo campo `url`, stringa HTTP o HTTPS da 8 a 4096 caratteri.

Output:
- schema e hostname normalizzato (IDNA per i nomi internazionalizzati);
- porta esplicita, se presente;
- indicazione se l'host è un IP literal;
- segmenti del percorso;
- nomi dei parametri query, mai i relativi valori;
- numero di parametri e presenza di fragment;
- SHA-256 dell'URL originale fornito.

Credenziali incorporate nell'URL, schemi diversi da HTTP/HTTPS, caratteri di controllo, backslash, porte non valide e query con più di 100 campi vengono rifiutati.

## Limiti

- Il risultato descrive solo la sintassi dell'input; non dimostra che host o risorsa esistano.
- Non vengono eseguiti DNS, crawling, scansioni, richieste HTTP o verifiche di disponibilità.
- L'hash identifica i byte UTF-8 della stringa originale, non prova provenienza o autenticità.
- Il modulo è classificato al massimo come `internal` e richiede `analysis.execute`.
- Il runner alpha consente esclusivamente moduli allowlisted con `network_policy=none` e sorgenti `local_fixture`.

## Attivazione in ambiente di sviluppo

Dopo aver applicato le migrazioni e configurato il database di sviluppo, eseguire da `backend`:

```bash
python -m app.seed_demo_module
```

Lo script registra sia `fixture.text_metrics@1.0.0` sia `fixture.url_inspect@1.0.0`. L'attivazione in un ambiente condiviso richiede le normali autorizzazioni e policy dell'installazione.
