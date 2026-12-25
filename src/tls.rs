//! Lettura dei certificati di un server ed esame di ciò che il server accetta.
//!
//! La stretta di mano vera la fa rustls. Per i server troppo vecchi, e per provare versioni e cifrature
//! una alla volta, basta mandare un ClientHello scritto qui e leggere che cosa risponde il server.
use crate::{Esito, b64, testo};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, SignatureScheme,
    client::{ResolvesClientCert, danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}},
    crypto::aws_lc_rs as motore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    sign::CertifiedKey,
};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const VERSIONI: [(u16, &str); 5] = [(0x0304, "TLS 1.3"), (0x0303, "TLS 1.2"), (0x0302, "TLS 1.1"), (0x0301, "TLS 1.0"), (0x0300, "SSL 3.0")];
const GRUPPI: [(u16, &str); 11] = [
    (0x11ec, "X25519MLKEM768"), (0x11eb, "SecP256r1MLKEM768"), (0x11ed, "SecP384r1MLKEM1024"), (0x1d, "X25519"), (0x17, "P-256"), (0x18, "P-384"),
    (0x19, "P-521"), (0x1e, "X448"), (0x100, "ffdhe2048"), (0x101, "ffdhe3072"), (0x102, "ffdhe4096"),
];
#[rustfmt::skip]
const CIFRE: [(u16, &str); 74] = [
    (0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256"), (0x1304, "TLS_AES_128_CCM_SHA256"), (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"), (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"), (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"), (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"), (0xc0ac, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"), (0xc0ad, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"), (0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"), (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"), (0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"), (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"), (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"), (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"), (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"), (0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"), (0xc09e, "TLS_DHE_RSA_WITH_AES_128_CCM"), (0xc09f, "TLS_DHE_RSA_WITH_AES_256_CCM"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"), (0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"), (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"), (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"), (0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"), (0x009a, "TLS_DHE_RSA_WITH_SEED_CBC_SHA"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"), (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"), (0xc09c, "TLS_RSA_WITH_AES_128_CCM"), (0xc09d, "TLS_RSA_WITH_AES_256_CCM"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"), (0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256"), (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"), (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"), (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"), (0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"), (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
    (0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"), (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"), (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"), (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"), (0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), (0x0005, "TLS_RSA_WITH_RC4_128_SHA"), (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"), (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"), (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"), (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"), (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"), (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0xc006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"), (0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA"), (0x003b, "TLS_RSA_WITH_NULL_SHA256"), (0x0002, "TLS_RSA_WITH_NULL_SHA"), (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x00a6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"), (0x00a7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"), (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"), (0x003a, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0x001b, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"), (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"), (0xc018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"), (0xc019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"), (0xc017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"), (0xc016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
];

fn nome(tabella: &[(u16, &str)], id: u16) -> String {
    tabella.iter().find(|v| v.0 == id).map_or(format!("0x{id:04X}"), |v| v.1.into())
}
fn numeri(tabella: &[(u16, &str)]) -> Vec<u16> {
    tabella.iter().map(|v| v.0).collect()
}

/* ---------- collegamento ---------- */

struct Dove {
    host: String,
    porta: u16,
    /// il nome chiesto al server, se è diverso da quello a cui ci si collega
    nome: String,
    avvio: String,
    attesa: Duration,
}

impl Dove {
    fn da(dati: &Value) -> Result<Dove, String> {
        let host = testo(dati, "host").trim_matches(['[', ']']).to_string();
        let porta = dati["porta"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).ok_or("La porta va da 1 a 65535")?;
        if host.is_empty() {
            return Err("Manca il nome del server".into());
        }
        let avvio = match testo(dati, "avvio") {
            "" => match porta {
                25 | 587 => "smtp",
                143 => "imap",
                110 => "pop3",
                21 => "ftp",
                389 | 3268 => "ldap",
                5432 => "postgres",
                3306 => "mysql",
                3389 => "rdp",
                5222 => "xmpp",
                _ => "tls",
            },
            altro => altro,
        };
        let nome = Some(testo(dati, "nome")).filter(|n| !n.is_empty()).unwrap_or(&host).to_string();
        Ok(Dove { nome, porta, avvio: avvio.into(), attesa: Duration::from_millis(dati["attesa"].as_u64().unwrap_or(5000).clamp(200, 60_000)), host })
    }

    fn apri(&self) -> Result<TcpStream, String> {
        let indirizzi: Vec<_> = (self.host.as_str(), self.porta).to_socket_addrs().map_err(|_| "Il nome non esiste nel DNS".to_string())?.collect();
        let mut errore = "Il nome non ha un indirizzo".to_string();
        for indirizzo in indirizzi {
            match TcpStream::connect_timeout(&indirizzo, self.attesa) {
                Ok(mut filo) => {
                    let _ = (filo.set_read_timeout(Some(self.attesa)), filo.set_write_timeout(Some(self.attesa)), filo.set_nodelay(true));
                    avvia(&mut filo, &self.avvio, &self.nome).map_err(|e| self.spiega(&e))?;
                    return Ok(filo);
                }
                Err(e) => errore = self.spiega(&e),
            }
        }
        Err(errore)
    }

    fn spiega(&self, e: &io::Error) -> String {
        use io::ErrorKind::*;
        match e.kind() {
            TimedOut | WouldBlock => format!("Nessuna risposta entro {} secondi", self.attesa.as_secs_f32()),
            ConnectionRefused => format!("Sulla porta {} non risponde nessuno", self.porta),
            ConnectionReset | ConnectionAborted | UnexpectedEof | BrokenPipe => "Il server ha chiuso il collegamento: sulla porta forse non c’è TLS".into(),
            HostUnreachable | NetworkUnreachable => "Il server non è raggiungibile da questa rete".into(),
            _ => e.to_string(),
        }
    }
}

/// I protocolli che cominciano in chiaro e passano a TLS su richiesta.
fn avvia(filo: &mut TcpStream, modo: &str, host: &str) -> io::Result<()> {
    let no = || Err(io::Error::other(format!("Il server {modo} non accetta di passare a TLS")));
    /* una riga alla volta, un byte alla volta: ciò che segue può già essere TLS */
    let fino = |filo: &mut TcpStream, buona: &str| -> io::Result<()> {
        for _ in 0..200 {
            let mut riga = Vec::new();
            while riga.last() != Some(&b'\n') && riga.len() < 8192 {
                let mut uno = [0];
                filo.read_exact(&mut uno)?;
                riga.push(uno[0]);
            }
            let riga = String::from_utf8_lossy(&riga);
            if riga.strip_prefix(buona).is_some_and(|resto| !resto.starts_with('-')) {
                return Ok(());
            }
            let codice = riga.as_bytes();
            if ["a NO", "a BAD", "-ERR"].iter().any(|k| riga.starts_with(k)) || (codice.len() > 3 && matches!(codice[0], b'4' | b'5') && codice[1..3].iter().all(u8::is_ascii_digit) && codice[3] == b' ') {
                break;
            }
        }
        no()
    };
    match modo {
        "smtp" => {
            fino(filo, "220")?;
            filo.write_all(b"EHLO ultracert-inator\r\n")?;
            fino(filo, "250")?;
            filo.write_all(b"STARTTLS\r\n")?;
            fino(filo, "220")
        }
        "imap" => {
            fino(filo, "*")?;
            filo.write_all(b"a STARTTLS\r\n")?;
            fino(filo, "a OK")
        }
        "pop3" => {
            fino(filo, "+OK")?;
            filo.write_all(b"STLS\r\n")?;
            fino(filo, "+OK")
        }
        "ftp" => {
            fino(filo, "220")?;
            filo.write_all(b"AUTH TLS\r\n")?;
            fino(filo, "234")
        }
        "ldap" => {
            filo.write_all(b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037")?;
            let mut testa = [0; 2];
            filo.read_exact(&mut testa)?;
            let mut lunghezza = testa[1] as usize;
            if lunghezza > 0x80 {
                let mut altri = [0; 4];
                let n = (lunghezza - 0x80).min(4);
                filo.read_exact(&mut altri[4 - n..])?;
                lunghezza = u32::from_be_bytes(altri) as usize;
            }
            let mut corpo = vec![0; lunghezza.min(65536)];
            filo.read_exact(&mut corpo)?;
            /* il codice di esito è un ENUMERATED che vale zero */
            if corpo.windows(3).any(|w| w == [0x0a, 1, 0]) { Ok(()) } else { no() }
        }
        "postgres" => {
            filo.write_all(&[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f])?;
            let mut esito = [0];
            filo.read_exact(&mut esito)?;
            if esito[0] == b'S' { Ok(()) } else { no() }
        }
        "mysql" => {
            let mut testa = [0; 4];
            filo.read_exact(&mut testa)?;
            let mut saluto = vec![0; u32::from_le_bytes([testa[0], testa[1], testa[2], 0]).min(65536) as usize];
            filo.read_exact(&mut saluto)?;
            /* dopo il nome della versione: numero del filo, 8 byte di sfida, uno zero e le capacità */
            let capacita = saluto.iter().position(|b| *b == 0).and_then(|fine| saluto.get(fine + 14..fine + 16)).map_or(0, |c| u16::from_le_bytes([c[0], c[1]]));
            if saluto[..].first() != Some(&10) || capacita & 0x800 == 0 {
                return no();
            }
            let mut domanda = vec![32, 0, 0, 1, 0, 0x8a, 0, 0, 0, 0, 0, 1, 33];
            domanda.resize(36, 0);
            filo.write_all(&domanda)
        }
        "rdp" => {
            filo.write_all(&[3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0])?;
            let mut risposta = [0; 19];
            filo.read_exact(&mut risposta)?;
            if risposta[11] == 2 && risposta[15] != 0 { Ok(()) } else { no() }
        }
        "xmpp" => {
            let fino_a = |filo: &mut TcpStream, fine: &str| -> io::Result<()> {
                let (mut letto, mut uno) = (Vec::new(), [0]);
                while !letto.ends_with(fine.as_bytes()) {
                    if letto.len() > 65536 || letto.ends_with(b"<failure") {
                        return no();
                    }
                    filo.read_exact(&mut uno)?;
                    letto.push(uno[0]);
                }
                Ok(())
            };
            write!(filo, "<?xml version='1.0'?><stream:stream to='{host}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")?;
            fino_a(filo, "</stream:features>")?;
            filo.write_all(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")?;
            fino_a(filo, "<proceed")?;
            fino_a(filo, ">")
        }
        "tls" => Ok(()),
        _ => Err(io::Error::other(format!("Protocollo sconosciuto: {modo}"))),
    }
}

/* ---------- lettura con rustls ---------- */

/// Accetta tutto e annota: a giudicare la catena è la pagina, che la mostra anche quando è sbagliata.
#[derive(Debug, Default)]
struct Taccuino {
    catena: Mutex<Vec<Vec<u8>>>,
    ocsp: Mutex<Vec<u8>>,
    /// i nomi delle CA da cui il server accetta un certificato client
    chiede: Mutex<Option<Vec<Vec<u8>>>>,
    nostro: Option<Arc<CertifiedKey>>,
}

impl ServerCertVerifier for Taccuino {
    fn verify_server_cert(&self, primo: &CertificateDer, altri: &[CertificateDer], _: &ServerName, ocsp: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        *self.catena.lock().unwrap() = std::iter::once(primo).chain(altri).map(|c| c.to_vec()).collect();
        *self.ocsp.lock().unwrap() = ocsp.into();
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ECDSA_NISTP521_SHA512, ED25519, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, ECDSA_SHA1_Legacy, RSA_PKCS1_SHA1]
    }
}

impl ResolvesClientCert for Taccuino {
    fn resolve(&self, ca: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        *self.chiede.lock().unwrap() = Some(ca.iter().map(|n| DistinguishedName::in_sequence(n).as_ref().to_vec()).collect());
        self.nostro.clone()
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// `{host, porta, nome?, avvio?, attesa?, client?: {catena, chiave}}`: la catena e com'è andata la stretta di mano.
pub fn server(dati: &Value) -> Esito {
    let dove = Dove::da(dati)?;
    let da_b64 = |v: &Value| crate::byte(&json!({"x": v}), "x");
    let nostro = match dati["client"].as_object() {
        None => None,
        Some(c) => {
            let catena = c["catena"].as_array().into_iter().flatten().map(|v| da_b64(v).map(CertificateDer::from)).collect::<Result<Vec<_>, _>>()?;
            let chiave = PrivateKeyDer::try_from(da_b64(&c["chiave"])?).map_err(|_| "La chiave del certificato client non è valida")?;
            Some(Arc::new(CertifiedKey::new(catena, motore::sign::any_supported_type(&chiave).map_err(|_| "La chiave del certificato client non è adatta a TLS")?)))
        }
    };
    let inizio = Instant::now();
    let mut filo = dove.apri()?;
    let ip = filo.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let taccuino = Arc::new(Taccuino { nostro, ..Default::default() });
    let mut esito = json!({"ip": ip, "porta": dove.porta, "avvio": dove.avvio});
    match stretta(&dove, &mut filo, &taccuino) {
        Ok(dettagli) => esito.as_object_mut().unwrap().extend(dettagli.as_object().unwrap().clone()),
        /* il certificato può essere arrivato lo stesso: succede quando il server ne pretende uno dal client */
        Err(errore) if !taccuino.catena.lock().unwrap().is_empty() => esito["avviso"] = errore.into(),
        Err(errore) => match saluto(&dove, 0x0303, &numeri(&CIFRE[5..]), &numeri(&GRUPPI), true) {
            Ok(s) if !s.catena.is_empty() => {
                *taccuino.catena.lock().unwrap() = s.catena;
                esito["versione"] = nome(&VERSIONI, s.versione).into();
                esito["cifra"] = nome(&CIFRE, s.cifra).into();
            }
            _ => return Err(errore),
        },
    }
    esito["ms"] = (inizio.elapsed().as_millis() as u64).into();
    esito["catena"] = taccuino.catena.lock().unwrap().iter().map(b64).collect();
    esito["ocsp"] = b64(&*taccuino.ocsp.lock().unwrap()).into();
    if let Some(ca) = &*taccuino.chiede.lock().unwrap() {
        esito["chiede"] = ca.iter().map(b64).collect();
    }
    Ok(esito)
}

fn stretta(dove: &Dove, filo: &mut TcpStream, taccuino: &Arc<Taccuino>) -> Esito {
    let nome_server = ServerName::try_from(dove.nome.clone()).map_err(|_| "Il nome del server non è valido")?;
    let mut config = ClientConfig::builder_with_provider(motore::default_provider().into())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(taccuino.clone())
        .with_client_cert_resolver(taccuino.clone());
    if dove.avvio == "tls" && !matches!(dove.porta, 465 | 636 | 853 | 990 | 993 | 995) {
        config.alpn_protocols = vec![b"h2".into(), b"http/1.1".into()];
    }
    let mut tls = ClientConnection::new(config.into(), nome_server).map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        tls.complete_io(filo).map_err(|e| if e.kind() == io::ErrorKind::InvalidData { allarme(&e.to_string()) } else { dove.spiega(&e) })?;
    }
    let mut esito = json!({
        "versione": tls.protocol_version().map(|v| nome(&VERSIONI, v.into())),
        "cifra": tls.negotiated_cipher_suite().map(|c| nome(&CIFRE, c.suite().into())),
        "gruppo": tls.negotiated_key_exchange_group().map(|g| nome(&GRUPPI, g.name().into())),
        "alpn": tls.alpn_protocol().map(String::from_utf8_lossy),
    });
    /* con TLS 1.3 il server dice se accetta il certificato client solo dopo la stretta di mano */
    if taccuino.chiede.lock().unwrap().is_some() {
        let _ = filo.set_read_timeout(Some(dove.attesa.min(Duration::from_millis(1500))));
        let mut canale = rustls::Stream::new(&mut tls, filo);
        let prova = canale.write_all(b"HEAD / HTTP/1.0\r\n\r\n").and_then(|_| canale.read(&mut [0; 1]));
        if let Err(e) = prova && e.kind() == io::ErrorKind::InvalidData {
            esito["avviso"] = allarme(&e.to_string()).into();
        }
    }
    Ok(esito)
}

fn allarme(testo: &str) -> String {
    let motivo = match testo.rsplit([' ', ':']).next().unwrap_or_default() {
        "CertificateRequired" => "il server pretende un certificato client",
        "BadCertificate" | "UnknownCA" | "CertificateUnknown" | "UnsupportedCertificate" | "CertificateExpired" | "AccessDenied" => "il server rifiuta il certificato client",
        "HandshakeFailure" | "ProtocolVersion" | "InsufficientSecurity" => "nessuna versione o cifratura in comune",
        "UnrecognizedName" | "UnrecognisedName" => "il server non conosce questo nome",
        _ => return format!("La stretta di mano TLS è fallita: {testo}"),
    };
    format!("La stretta di mano TLS è fallita: {motivo}")
}

/* ---------- esame ---------- */

#[derive(Default)]
struct Saluto {
    versione: u16,
    cifra: u16,
    gruppo: Option<String>,
    catena: Vec<Vec<u8>>,
}
enum Rifiuto {
    /// il server ha risposto di no
    No,
    /// non si sa: la rete o il server hanno avuto un problema
    Boh(String),
}

/// Prova ogni versione con ogni cifratura: il server ne sceglie una, la si toglie dall'elenco e si ricomincia.
pub fn esame(dati: &Value) -> Esito {
    let dove = Dove::da(dati)?;
    dove.apri()?;
    let dove = &dove;
    let (versioni, gruppi) = std::thread::scope(|s| {
        let versioni: Vec<_> = VERSIONI.iter().map(|(v, titolo)| s.spawn(move || elenca(dove, *v, titolo))).collect();
        let gruppi: Vec<_> = GRUPPI.iter().map(|(g, titolo)| s.spawn(move || saluto(dove, 0x0304, &numeri(&CIFRE[..5]), &[*g], false).is_ok().then_some(*titolo))).collect();
        (versioni.into_iter().filter_map(|f| f.join().ok()).collect::<Vec<_>>(), gruppi.into_iter().filter_map(|f| f.join().ok()?).collect::<Vec<_>>())
    });
    Ok(json!({"versioni": versioni, "gruppi": gruppi}))
}

fn elenca(dove: &Dove, versione: u16, titolo: &str) -> Value {
    let mut restano: Vec<u16> = CIFRE.iter().map(|c| c.0).filter(|c| (c >> 8 == 0x13) == (versione == 0x0304)).collect();
    let (mut trovate, mut incerto, mut ritenta) = (vec![], None, true);
    while !restano.is_empty() {
        match saluto(dove, versione, &restano, &numeri(&GRUPPI), false) {
            Ok(s) if s.versione == versione && restano.contains(&s.cifra) => {
                restano.retain(|c| *c != s.cifra);
                trovate.push(json!({"nome": nome(&CIFRE, s.cifra), "gruppo": s.gruppo}));
            }
            Ok(_) | Err(Rifiuto::No) => break,
            /* troppi collegamenti insieme: si riprova una volta */
            Err(Rifiuto::Boh(_)) if ritenta => ritenta = false,
            Err(Rifiuto::Boh(e)) => {
                incerto = Some(e);
                break;
            }
        }
    }
    json!({"versione": titolo, "cifre": trovate, "incerto": incerto})
}

fn con_lunghezza(byte_lunghezza: usize, corpo: &[u8]) -> Vec<u8> {
    [&(corpo.len() as u32).to_be_bytes()[4 - byte_lunghezza..], corpo].concat()
}
fn coppie(numeri: &[u16]) -> Vec<u8> {
    numeri.iter().flat_map(|n| n.to_be_bytes()).collect()
}

fn client_hello(nome: &str, versione: u16, cifre: &[u16], gruppi: &[u16]) -> Vec<u8> {
    let mut caso = [0; 64];
    let _ = motore::default_provider().secure_random.fill(&mut caso);
    let mut estensioni = Vec::new();
    let mut estensione = |tipo: u16, corpo: Vec<u8>| estensioni.extend([tipo.to_be_bytes().to_vec(), con_lunghezza(2, &corpo)].concat());
    if nome.parse::<std::net::IpAddr>().is_err() {
        estensione(0, con_lunghezza(2, &[vec![0], con_lunghezza(2, nome.as_bytes())].concat()));
    }
    estensione(10, con_lunghezza(2, &coppie(gruppi)));
    estensione(11, vec![1, 0]);
    if versione >= 0x0303 {
        estensione(13, con_lunghezza(2, &coppie(&[0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201])));
    }
    if versione == 0x0304 {
        estensione(43, con_lunghezza(1, &coppie(&[0x0304])));
        /* nessuna chiave: il server risponde quale gruppo vuole, senza che qui serva calcolarla */
        estensione(51, vec![0, 0]);
    }
    let corpo = [
        coppie(&[versione.min(0x0303)]),
        caso[..32].to_vec(),
        con_lunghezza(1, if versione == 0x0304 { &caso[32..] } else { &[] }),
        con_lunghezza(2, &coppie(&[cifre, &[0x00ff]].concat())),
        vec![1, 0],
        if versione == 0x0300 { vec![] } else { con_lunghezza(2, &estensioni) },
    ]
    .concat();
    let messaggio = [vec![1], con_lunghezza(3, &corpo)].concat();
    [vec![22], coppie(&[versione.min(0x0301)]), con_lunghezza(2, &messaggio)].concat()
}

/// Manda un ClientHello e legge la risposta; con `intera` aspetta anche i certificati, che fino a TLS 1.2 viaggiano in chiaro.
fn saluto(dove: &Dove, versione: u16, cifre: &[u16], gruppi: &[u16], intera: bool) -> Result<Saluto, Rifiuto> {
    use io::ErrorKind::*;
    let mut filo = dove.apri().map_err(Rifiuto::Boh)?;
    let guasto = |e: io::Error| match e.kind() {
        ConnectionReset | ConnectionAborted | UnexpectedEof | BrokenPipe => Rifiuto::No,
        _ => Rifiuto::Boh(dove.spiega(&e)),
    };
    filo.write_all(&client_hello(&dove.nome, versione, cifre, gruppi)).map_err(guasto)?;
    let (mut esito, mut dati) = (Saluto::default(), Vec::new());
    loop {
        let mut testa = [0; 5];
        filo.read_exact(&mut testa).map_err(guasto)?;
        let mut corpo = vec![0; u16::from_be_bytes([testa[3], testa[4]]) as usize];
        filo.read_exact(&mut corpo).map_err(guasto)?;
        if testa[0] != 22 || testa[1] != 3 || dati.len() > 1 << 20 {
            return Err(Rifiuto::No);
        }
        dati.extend(corpo);
        while dati.len() >= 4 {
            let fine = 4 + u32::from_be_bytes([0, dati[1], dati[2], dati[3]]) as usize;
            if dati.len() < fine {
                break;
            }
            let messaggio: Vec<u8> = dati.drain(..fine).collect();
            if messaggio_letto(&mut esito, messaggio[0], &messaggio[4..], intera).ok_or(Rifiuto::No)? {
                return Ok(esito);
            }
        }
    }
}

/// Vero quando non serve leggere altro; `None` se il messaggio è scritto male.
fn messaggio_letto(esito: &mut Saluto, tipo: u8, m: &[u8], intera: bool) -> Option<bool> {
    let due = |m: &[u8], i: usize| Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]));
    match tipo {
        2 => {
            esito.versione = due(m, 0)?;
            let dopo = 35 + *m.get(34)? as usize;
            esito.cifra = due(m, dopo)?;
            let mut i = dopo + 5;
            while let (Some(id), Some(lunghezza)) = (due(m, i), due(m, i + 2)) {
                match id {
                    43 => esito.versione = due(m, i + 4)?,
                    51 => esito.gruppo = Some(nome(&GRUPPI, due(m, i + 4)?)),
                    _ => {}
                }
                i += 4 + lunghezza as usize;
            }
            /* senza scambio di chiavi effimero, o con TLS 1.3, non c'è altro da sapere */
            Some(!intera && (esito.versione == 0x0304 || !nome(&CIFRE, esito.cifra).contains("DH")))
        }
        11 => {
            let mut i = 3;
            while i + 3 <= m.len() {
                let lunghezza = u32::from_be_bytes([0, m[i], m[i + 1], m[i + 2]]) as usize;
                esito.catena.push(m.get(i + 3..i + 3 + lunghezza)?.to_vec());
                i += 3 + lunghezza;
            }
            Some(intera)
        }
        12 => {
            esito.gruppo = Some(if nome(&CIFRE, esito.cifra).contains("ECDH") {
                if *m.first()? == 3 { nome(&GRUPPI, due(m, 1)?) } else { "curva propria".into() }
            } else {
                format!("DH {} bit", due(m, 0)? * 8)
            });
            Some(!intera)
        }
        14 => Some(true),
        _ => Some(false),
    }
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn legge_un_server_hello() {
        let hello = |estensioni: &[u8]| [&[3, 3][..], &[7; 32], &[0], &[0x13, 1], &[0], &con_lunghezza(2, estensioni)].concat();
        let mut esito = Saluto::default();
        assert_eq!(messaggio_letto(&mut esito, 2, &hello(&[0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0x11, 0xec]), false), Some(true));
        assert_eq!((esito.versione, esito.cifra, esito.gruppo.as_deref()), (0x0304, 0x1301, Some("X25519MLKEM768")));
        /* messaggi tagliati: mai un errore di programma */
        let intero = hello(&[0, 43, 0, 2, 3, 4]);
        for fine in 0..intero.len() {
            messaggio_letto(&mut Saluto::default(), 2, &intero[..fine], false);
            messaggio_letto(&mut Saluto::default(), 11, &intero[..fine], true);
            messaggio_letto(&mut Saluto { cifra: 0xc02f, ..Default::default() }, 12, &intero[..fine], true);
        }
    }

    #[test]
    fn le_tabelle_non_hanno_doppioni() {
        let mut viste = std::collections::HashSet::new();
        assert!(CIFRE.iter().all(|c| viste.insert(c.0)));
    }
}
