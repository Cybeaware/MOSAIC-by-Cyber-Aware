# Normalizzazione degli indicatori OSINT

Il modulo `fixture.indicator_normalize@1.0.0` normalizza esclusivamente indicatori inseriti dall'operatore: IP, domini, email, URL e username.

## Confini operativi

- Esecuzione locale, senza DNS, HTTP, scraping o interrogazioni verso terzi.
- Nessun accesso a servizi esterni e nessuna enumerazione automatica di account.
- L'hash SHA-256 dell'input originale consente di collegare il risultato al valore ricevuto senza alterare la traccia di provenienza.
- Per gli URL, i valori dei parametri query non vengono copiati nell'output; viene restituito soltanto il numero di parametri e un hash.
- La normalizzazione è un aiuto alla deduplicazione, non dimostra che due indicatori appartengano alla stessa persona o organizzazione.

## Esempio

Input: `{"indicator_type":"domain","value":"BÜCHER.example."}`

Output normalizzato: `xn--bcher-kva.example`

## Uso corretto dei risultati

Conservare il valore originale come evidenza secondo le policy dell'indagine. Usare `normalized_value` per confronti esatti e richiedere revisione umana prima di creare correlazioni o relazioni verificate.

## Promozione esplicita nel Knowledge Graph

Dalla tabella dei job dell'indagine, l'operatore apre prima il dettaglio di un job completato: il dettaglio recupera l'output dell'ultimo tentativo riuscito. Se l'output contiene un indicatore normalizzato, l'interfaccia mostra l'azione **Promuovi indicatore nel Knowledge Graph**. L'azione invia una richiesta esplicita a `POST /api/v1/jobs/{job_id}/promote-indicator`; il server ricontrolla stato, modulo sorgente, schema dell'output, autorizzazioni e duplicati prima di creare entità e identificativo. Dopo la promozione, l'interfaccia ricarica i dati dell'indagine e seleziona la nuova entità.

La promozione UI corrente non associa automaticamente un reperto: per creare l'osservazione collegata a un'evidenza è necessario usare l'endpoint con `evidence_id` e la relativa autorizzazione di lettura. Le entità create restano `under_review`; la promozione non verifica l'identità né crea relazioni confermate.

### Collegamento opzionale a un reperto dall'interfaccia

Nel pannello dei job dell'indagine è possibile selezionare un reperto prima di promuovere un risultato normalizzato. Se viene selezionato, la UI invia `evidence_id` e una confidenza iniziale esplicita di `0.5`; il backend crea un'osservazione `suggestion` legata al reperto, all'entità e al riferimento del job/tentativo. Se non viene selezionato alcun reperto, viene creata soltanto l'entità e il relativo identificativo. Il collegamento è subordinato al controllo server-side di appartenenza all'indagine e del permesso `evidence.read`; la confidenza non rappresenta una probabilità statistica né una verifica automatica.
