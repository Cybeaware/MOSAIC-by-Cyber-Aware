# Job lease fencing

Ogni assegnazione genera un record `JobAttempt` con UUID proprio. Il control plane restituisce tale identificativo come `attempt_id` al worker insieme al job.

Le richieste di start, complete e fail devono includere l'header `X-MOSAIC-Attempt-ID`. Il server verifica che:
- il job sia ancora assegnato al worker autenticato;
- esista un tentativo attivo per quel worker e quel job;
- l'UUID del tentativo coincida esattamente con quello presentato.

Un worker che riprende dopo una scadenza, oppure che invia una risposta tardiva dopo una nuova assegnazione, riceve HTTP 409 e non può modificare lo stato del job. L'UUID del tentativo opera come token di fencing applicativo.

I client worker devono aggiornarsi insieme al control plane: le richieste prive dell'header sono rifiutate da FastAPI.

L'identificativo del tentativo viene inoltre incluso nei dettagli degli eventi di audit di assegnazione, avvio, completamento, fallimento e recupero lease. Questo consente di ricostruire la sequenza dei tentativi senza registrare i payload di input.
