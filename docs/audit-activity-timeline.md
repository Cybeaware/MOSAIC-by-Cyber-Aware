# Cronologia delle attività di un'indagine

MOSAIC espone una vista read-only degli eventi append-only associati a una singola indagine.

## Endpoint

`GET /api/v1/investigations/{investigation_id}/audit/events`

Query:
- `limit`: da 1 a 200, predefinito 100.
- `offset`: da 0 a 100000, predefinito 0.

È richiesto il permesso `audit.read`. L'endpoint applica lo scope di installazione e indagine dell'utente autenticato e restituisce gli eventi dal più recente al meno recente. La risposta contiene il totale, i parametri di paginazione e, per ogni evento, attore, azione, esito, dettagli, hash precedente e hash dell'evento.

## Interpretazione

- L'hash dell'evento consente di confrontare il record con la catena verificata dall'endpoint `GET /api/v1/investigations/{investigation_id}/audit/integrity`.
- La cronologia è una vista di consultazione: non modifica, corregge o cancella gli eventi.
- L'accesso alla cronologia non sostituisce la verifica d'integrità.
- Una catena hash valida non dimostra che tutti gli eventi storici siano stati registrati né che il contenuto o la fonte siano veritieri.

## Osservazioni forensi nel Knowledge Graph

La UI consente di aggiungere un'osservazione a un'entità già creata. Ogni osservazione deve indicare un reperto dell'indagine accessibile all'utente, una categoria (`raw`, `interpretation` o `suggestion`), un riferimento puntuale alla fonte e una confidenza tra 0 e 1. Il backend verifica il permesso `evidence.read` sul reperto prima di salvare l'osservazione. La data/ora, se specificata, deve essere inviata con fuso orario.

Le osservazioni non sono prove autonome: sono record analitici collegati a un reperto e alla relativa provenienza. Un'interpretazione o un suggerimento non deve essere presentato come fatto verificato.
