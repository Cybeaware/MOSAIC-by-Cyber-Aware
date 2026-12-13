# Risoluzione delle entità

## Fusione controllata

`POST /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/merge`

Richiede `graph.verify`. Il body contiene `canonical_entity_id` e una motivazione obbligatoria. La sorgente e la destinazione devono appartenere alla stessa indagine e installazione, avere lo stesso tipo e non essere già alias. La destinazione deve essere un'entità canonica attiva.

La fusione non elimina entità e non sposta automaticamente identificativi, attributi, osservazioni o relazioni: la sorgente diventa un alias con stato `merged` e campo `canonical_entity_id`. In questo modo le provenienze restano collegate agli oggetti originari e non si perde la cronologia. I client possono risolvere l'alias seguendo il puntatore canonico. Le versioni delle due entità vengono incrementate.

Ogni fusione crea un evento `EntityResolutionEvent` append-only con motivazione, versioni precedenti, identificativi delle entità e hash SHA-256 del contenuto canonico. Viene inoltre registrata un'attività investigativa. La fusione non è una cancellazione né una verifica automatica delle relazioni.

## Migrazione

La migrazione `0030_entity_resolution_merge_pointer` aggiunge il puntatore canonico con FK composita nella stessa indagine/installazione, vincoli sullo stato e indice per la risoluzione degli alias.

## Limiti attuali

La risoluzione ricorsiva di catene di alias è deliberatamente evitata: una destinazione già unita viene rifiutata. I dati collegati all'entità sorgente non vengono riscritti automaticamente. L'operazione split selettiva e la UI di revisione saranno implementate separatamente.
