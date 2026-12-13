# Correlazioni tra entità

MOSAIC può generare correlazioni candidate tra entità della stessa indagine usando identificativi esatti condivisi (stesso tipo e valore normalizzato).

## Generazione

`POST /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/correlations/suggest?limit=20`

Richiede `graph.edit`. Il limite è compreso tra 1 e 50. Le correlazioni già pendenti o accettate per la stessa coppia (in entrambe le direzioni) non vengono duplicate.

Il metodo `shared_identifier_exact_v1` usa un punteggio euristico deterministico, non una probabilità statistica. La motivazione mostra i tipi di identificativo condivisi, non i valori grezzi. Ogni risultato resta `pending`: non unisce entità e non crea relazioni verificate.

## Revisione

`POST /api/v1/investigations/{investigation_id}/graph/correlations/{correlation_id}/review`

Body JSON: `{"review_status":"accepted"}` oppure `{"review_status":"rejected"}`. Richiede `graph.verify`. Solo le correlazioni pendenti possono essere esaminate; le successive modifiche vengono rifiutate con HTTP 409.

Tutte le operazioni sono limitate all'indagine e all'installazione dell'attore e generano eventi di attività.


## Correlazioni temporali

`GET /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/temporal-correlations?window_hours=24&limit=20`

Richiede `graph.read`. Confronta le osservazioni dell'entità con quelle di altre entità nella stessa indagine e installazione. La finestra è configurabile da 1 a 720 ore; sono considerate al massimo 200 osservazioni dell'entità sorgente e 5.000 osservazioni candidate.

Il punteggio è una misura euristica della sola prossimità temporale: `1 - delta_seconds / window_seconds`. Le osservazioni per cui l'attore non dispone di `evidence.read` vengono escluse. L'endpoint non crea correlazioni persistenti, non modifica il grafo e non deduce causalità, identità o relazione. I risultati sono spunti da verificare manualmente.
