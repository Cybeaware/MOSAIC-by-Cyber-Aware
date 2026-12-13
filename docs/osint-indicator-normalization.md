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
