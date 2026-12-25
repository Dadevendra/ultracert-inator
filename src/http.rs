//! Richieste HTTP per CRL, OCSP, marche temporali, ACME e certificati degli emittenti.
use crate::{Esito, b64, byte, testo};
use serde_json::{Value, json};
use std::{io::Read, sync::OnceLock, time::Duration};

const LIMITE: u64 = 50 << 20;

/// Va chiamata prima di tutto: rustls vuole sapere quale crittografia usare.
pub fn prepara() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn http(dati: &Value) -> Esito {
    static CLIENTE: OnceLock<Result<reqwest::blocking::Client, String>> = OnceLock::new();
    let cliente = CLIENTE
        .get_or_init(|| {
            /* usa il proxy e le CA fidate del sistema */
            reqwest::blocking::Client::builder()
                .user_agent(concat!("Ultracert-inator/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()?;
    let url = reqwest::Url::parse(testo(dati, "url")).map_err(|_| "Indirizzo non valido".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{}: si possono usare solo indirizzi http e https", url.scheme()));
    }
    let corpo = byte(dati, "corpo")?;
    let metodo = testo(dati, "metodo").parse().unwrap_or(if corpo.is_empty() { reqwest::Method::GET } else { reqwest::Method::POST });
    let mut richiesta = cliente.request(metodo, url.clone()).timeout(Duration::from_millis(dati["attesa"].as_u64().unwrap_or(20_000)));
    for (nome, valore) in dati["intestazioni"].as_object().into_iter().flatten() {
        richiesta = richiesta.header(nome, valore.as_str().unwrap_or_default());
    }
    let host = url.host_str().unwrap_or_default();
    let risposta = richiesta.body(corpo).send().map_err(|e| {
        let causa = std::iter::successors(std::error::Error::source(&e), |c| c.source()).last().map(|c| c.to_string()).unwrap_or_default();
        if e.is_timeout() { format!("{host} non risponde") } else { format!("{host} non è raggiungibile: {causa}") }
    })?;
    let mut intestazioni = serde_json::Map::new();
    for nome in risposta.headers().keys() {
        let valori: Vec<_> = risposta.headers().get_all(nome).iter().filter_map(|v| v.to_str().ok()).collect();
        intestazioni.insert(nome.to_string(), valori.join(", ").into());
    }
    let (stato, finale) = (risposta.status().as_u16(), risposta.url().to_string());
    let mut corpo = Vec::new();
    risposta.take(LIMITE + 1).read_to_end(&mut corpo).map_err(|_| format!("{host} ha interrotto la risposta"))?;
    if corpo.len() as u64 > LIMITE {
        return Err(format!("{host}: la risposta supera 50 MB"));
    }
    Ok(json!({"stato": stato, "url": finale, "intestazioni": intestazioni, "corpo": b64(corpo)}))
}
