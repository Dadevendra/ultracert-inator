# Ultracert-inator

[Cert-inator](https://dadevendra.github.io/tool-inator/Cert-inator.html) con ciò che una pagina web
non può fare: un programma per Windows che legge i certificati dai server, li cerca nelle cartelle,
usa l'archivio di Windows, controlla le revoche e chiede certificati a Let's Encrypt.

È un solo file, `Ultracert-inator.exe`: non si installa e non chiede di essere amministratore. Serve
Windows 10 o 11 a 64 bit, con il runtime WebView2 di Microsoft (in Windows 11 c'è già, in Windows 10
quasi sempre).

> L'eseguibile non è firmato: al primo avvio SmartScreen avvisa. **Ulteriori informazioni → Esegui
> comunque**, dopo aver confrontato lo SHA-256 con quello pubblicato accanto al file.

## Che cosa aggiunge

- **Server.** Un elenco di nomi, porte e reti (`192.168.1.0/24:443,8443`): di ognuno mostra
  certificato, scadenza, versione di TLS e problemi, compresi la CA intermedia che il server dimentica
  di mandare e il giudizio di Windows. Legge anche SMTP, IMAP, POP3, FTP, LDAP, Desktop remoto,
  PostgreSQL, MySQL e XMPP, che cominciano in chiaro, e i server con il solo TLS 1.0. Può presentarsi
  con un certificato client. L'elenco resta salvato; i risultati escono in CSV e come promemoria.
- **Esame** di un server: versioni da SSL 3.0 a TLS 1.3, cifrature da togliere, scambio delle chiavi,
  anche quello resistente ai computer quantistici.
- **Trova i server di un dominio**, dai registri pubblici dei certificati (crt.sh).
- **Cartelle.** Cerca certificati, chiavi, PFX e keystore in una cartella e in quelle che contiene.
- **Windows.** Elenca, aggiunge, esporta e toglie i certificati dell'utente e del computer. Una chiave
  non esportabile o su smart card si può usare per firmare, senza che esca da dove si trova.
- **Let's Encrypt**, o un'altra CA con ACME: certificati gratuiti, anche con l'asterisco, dimostrando
  di controllare il nome con un record DNS o un file sul sito.
- **Verifica e Revoca online.** Scarica gli emittenti mancanti, le risposte OCSP e le CRL.
- **Firma con marca temporale**, da un servizio RFC 3161.
- I file si aprono anche con «Apri con», o trascinandoli sull'icona del programma.

Tutto il resto (leggere, creare, convertire, confrontare, firmare, cifrare, revocare) è
[Cert-inator](https://github.com/Dadevendra/tool-inator#cert-inator), identico.

## Che cosa esce dal computer

Chiavi, password e certificati no. In rete va ciò che si chiede: il collegamento ai server
controllati, le richieste di CRL, OCSP, emittenti e marche temporali agli indirizzi scritti nei
certificati, il dominio cercato su crt.sh, i nomi mandati alla CA e, per controllare i record DNS, a
`dns.google`. Il programma usa il proxy di Windows per HTTP e HTTPS; ai server controllati si collega
direttamente.

## Com'è fatto

È scritto in Rust con [Tauri](https://tauri.app): un eseguibile piccolo e veloce, senza un browser
dentro. L'interfaccia è la pagina di Cert-inator, che Windows mostra con WebView2, per questo lo stile
è lo stesso di Tool-inator.

| Percorso | Contenuto |
| --- | --- |
| `src/tls.rs` | Lettura ed esame dei server: rustls, più un ClientHello scritto a mano per le versioni vecchie. |
| `src/http.rs`, `src/cartelle.rs` | Richieste HTTP e ricerca nelle cartelle. |
| `src/archivio.rs` | Archivio dei certificati, chiavi e giudizio di Windows. |
| `ui/ultra.js`, `ui/ultra.css` | Le schede in più. |
| `ui/index.html`, `ui/assets/` | Copia di Cert-inator: non si modifica qui. |

Per portare qui una versione nuova di Cert-inator, con i due repository affiancati:

```sh
python tools/aggiorna_ui.py ../tool-inator
```

## Compilare e provare

```sh
cargo test
cargo build --release
python prove/prova.py target/release/ultracert-inator.exe
```

La prova usa il programma come una persona, contro server accesi con OpenSSL 3; servono Python con
`playwright` e, per la parte su Let's Encrypt, `pebble`. Su Linux e macOS lo stesso programma serve la
pagina a un browser, senza l'archivio di Windows: basta per provare tutto il resto.

GitHub Actions compila e prova l'eseguibile a ogni modifica e lo allega al risultato, se
nell'account c'è spazio. Un tag `v*` pubblica la release con il file e il suo SHA-256.
