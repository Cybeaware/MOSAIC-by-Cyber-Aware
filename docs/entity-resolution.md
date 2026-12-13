# Risoluzione delle entità

## Fusione controllata

`POST /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/merge`

Richiede `graph.verify`. Il body contiene `canonical_entity_id` e una motivazione obbligatoria. La sorgente e la destinazione devono appartenere alla stessa indagine e installazione, avere lo stesso tipo e non essere già alias. La destinazione deve essere un'entità canonica attiva.

La fusione non elimina entità e non sposta automaticamente identificativi, attributi, osservazioni o relazioni: la sorgente diventa un alias con stato `merged` e campo `canonical_entity_id`. In questo modo le provenienze restano collegate agli oggetti originari e non si perde la cronologia. I client possono risolvere l'alias seguendo il puntatore canonico. Le versioni delle due entità vengono incrementate.

Ogni fusione crea un evento `EntityResolutionEvent` append-only con motivazione, versioni precedenti, identificativi delle entità e hash SHA-256 del contenuto canonico. Viene inoltre registrata un'attività investigativa. La fusione non è una cancellazione né una verifica automatica delle relazioni.

## Consultazione dello storico

`GET /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/resolution-history?limit=100`

Richiede `graph.read` e restituisce gli eventi merge/split che coinvolgono l'entità, con operazione, riferimento dell'operatore, data, dettagli e hash. Il limite è compreso tra 1 e 500; la ricerca considera gli ultimi 5000 eventi dell'indagine. Lo storico non espone eventi di altre indagini o installazioni.

## Migrazione

La migrazione `0030_entity_resolution_merge_pointer` aggiunge il puntatore canonico con FK composita nella stessa indagine/installazione, vincoli sullo stato e indice per la risoluzione degli alias.

## Separazione selettiva

`POST /api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/split`

Richiede `graph.verify`. Crea una nuova entità dello stesso tipo e consente di selezionare fino a 100 identificativi, 100 attributi e 100 osservazioni da riassegnare. È obbligatorio fornire una motivazione e selezionare almeno un record. Ogni ID deve appartenere all'entità sorgente e alla stessa indagine/installazione.

Per le osservazioni viene verificato anche il permesso `evidence.read` su ogni evidenza collegata prima della riassegnazione. Gli ID delle evidenze, le fonti e i riferimenti di provenienza non vengono modificati. L'operazione crea un evento append-only `split` e un'attività investigativa.

Relazioni e correlazioni non vengono spostate automaticamente: possono rappresentare fatti che coinvolgono ancora l'entità originale e richiedono una revisione umana. L'entità sorgente resta presente e la sua versione viene incrementata.

## Limiti attuali

La risoluzione ricorsiva di catene di alias è deliberatamente evitata: una destinazione già unita viene rifiutata. La UI per la revisione e la visualizzazione della cronologia degli eventi deve ancora essere completata. Gli hash degli eventi consentono di rilevare alterazioni del contenuto registrato, ma non costituiscono una firma digitale dell'identità dell'operatore né un ancoraggio esterno.
