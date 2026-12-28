# Knowledge Graph: revisione ed esportazione

## Revisione delle relazioni

`POST /api/v1/investigations/{investigation_id}/graph/relationships/{relationship_id}/review`

Richiede il permesso `graph.verify`. Il body accetta `verification_status` con uno dei valori `verified`, `disputed` o `rejected`, e una nota facoltativa fino a 1000 caratteri. La transizione è consentita soltanto da `suggested`; ogni decisione successiva restituisce HTTP 409. L'azione è registrata nel log attività dell'indagine.

La precedente rotta `/relationships/{relationship_id}/verify` resta disponibile per compatibilità.

## Esportazione JSON

`GET /api/v1/investigations/{investigation_id}/graph/export`

Richiede `graph.read` e produce `mosaic.graph-export.v1`, con entità, relazioni, correlazioni, identificativi, attributi e osservazioni. Le osservazioni sono incluse soltanto se l'attore dispone anche di `evidence.read` per la relativa evidenza; il conteggio delle osservazioni omesse è riportato separatamente.

Per evitare esportazioni monolitiche, l'endpoint applica limiti massimi per categoria e restituisce HTTP 413 quando vengono superati. L'esportazione è limitata all'indagine e all'installazione autorizzate. Il JSON non sostituisce un backup completo del database o degli oggetti di evidenza.
