# Worker region policy

I manifest dei moduli possono dichiarare `allowed_regions`, una lista opzionale di regioni autorizzate per l'esecuzione. Se la lista è vuota o assente, il modulo non impone un vincolo geografico aggiuntivo; se contiene valori, il worker deve appartenere a una delle regioni elencate. Un manifest con valore malformato viene rifiutato in modo fail-closed.

La regione viene dichiarata durante la registrazione del worker e rimane associata alla sua identità nell'installazione. Questo controllo integra, senza sostituirli, i vincoli di installazione, classificazione, versione, capacità e policy di rete.

La regione di destinazione per singolo job e le regole di residenza dati a livello organizzazione/indagine restano da modellare come policy esplicite prima di abilitare fonti reali.


## Residenza dei dati per installazione, organizzazione e indagine

La regione effettiva di un job viene risolta in ordine di specificità:

1. regione impostata sull'indagine;
2. in assenza, regione impostata sull'organizzazione;
3. in assenza, regione dell'installazione.

Il worker può ricevere il job soltanto se la propria regione coincide con la regione effettiva
(normalizzazione in minuscolo). Un valore esplicito vuoto o non valido blocca il job.
La regione dell'installazione è inizializzata a `eu` per le installazioni esistenti;
le regioni di organizzazione e indagine sono opzionali e sovrascrivono il valore ereditato.

La migrazione `0028_data_residency_regions` aggiunge i campi e i vincoli di base.
Questi identificatori sono codici regionali applicativi, non una verifica automatica
della localizzazione fisica del database o dello storage: il deployment deve garantire
che i servizi e i backup rispettino la regione dichiarata.
