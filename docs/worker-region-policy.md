# Worker region policy

I manifest dei moduli possono dichiarare `allowed_regions`, una lista opzionale di regioni autorizzate per l'esecuzione. Se la lista è vuota o assente, il modulo non impone un vincolo geografico aggiuntivo; se contiene valori, il worker deve appartenere a una delle regioni elencate. Un manifest con valore malformato viene rifiutato in modo fail-closed.

La regione viene dichiarata durante la registrazione del worker e rimane associata alla sua identità nell'installazione. Questo controllo integra, senza sostituirli, i vincoli di installazione, classificazione, versione, capacità e policy di rete.

La regione di destinazione per singolo job e le regole di residenza dati a livello organizzazione/indagine restano da modellare come policy esplicite prima di abilitare fonti reali.
