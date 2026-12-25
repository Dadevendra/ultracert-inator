//! Ultracert-inator: l'interfaccia di Cert-inator con ciò che una pagina web non può fare.
//! Tutto passa da `esegui`: un comando e i suoi dati in JSON, con i byte in Base64.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod archivio;
mod cartelle;
mod http;
mod tls;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

type Esito = Result<Value, String>;

fn b64(dati: impl AsRef<[u8]>) -> String {
    STANDARD.encode(dati)
}
fn testo<'a>(dati: &'a Value, campo: &str) -> &'a str {
    dati[campo].as_str().unwrap_or_default()
}
fn byte(dati: &Value, campo: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(testo(dati, campo)).map_err(|_| format!("{campo}: Base64 non valido"))
}

fn esegui_comando(comando: &str, dati: &Value) -> Esito {
    match comando {
        "server" => tls::server(dati),
        "esame" => tls::esame(dati),
        "http" => http::http(dati),
        "cartella" => cartelle::cerca(dati),
        "avvio" => cartelle::avvio(),
        _ => archivio::esegui(comando, dati),
    }
}

#[cfg(windows)]
mod finestra {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent, webview::NewWindowResponse};

    /// La pagina sta decidendo se si può chiudere: un secondo clic sulla X chiude comunque.
    static CHIEDE: AtomicBool = AtomicBool::new(false);

    #[tauri::command]
    async fn esegui(app: AppHandle, comando: String, dati: Value) -> Esito {
        if comando == "chiudi" {
            if dati["si"] == true { app.exit(0) } else { CHIEDE.store(false, Relaxed) }
            return Ok(Value::Null);
        }
        tauri::async_runtime::spawn_blocking(move || esegui_comando(&comando, &dati))
            .await
            .unwrap_or_else(|_| Err("Errore interno: riprova".into()))
    }

    pub fn apri() {
        tauri::Builder::default()
            .invoke_handler(tauri::generate_handler![esegui])
            .on_window_event(|finestra, evento| {
                /* una chiave appena creata e non ancora salvata andrebbe persa: prima si chiede alla pagina */
                if let WindowEvent::CloseRequested { api, .. } = evento
                    && !CHIEDE.swap(true, Relaxed)
                    && let Some(pagina) = finestra.app_handle().get_webview_window("main")
                    && pagina.eval("ultracertChiudi()").is_ok()
                {
                    api.prevent_close();
                }
            })
            .setup(|app| {
                WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                    .title("Ultracert-inator")
                    .inner_size(1320.0, 900.0)
                    .min_inner_size(360.0, 480.0)
                    /* i file si trascinano sulla pagina, che li legge da sé */
                    .disable_drag_drop_handler()
                    .on_navigation(|url| url.host_str() == Some("tauri.localhost"))
                    .on_new_window(|url, _| {
                        archivio::apri_nel_browser(url.as_str());
                        NewWindowResponse::Deny
                    })
                    .build()?;
                Ok(())
            })
            .run(tauri::generate_context!())
            .expect("la finestra non si apre: serve il runtime WebView2 di Microsoft");
    }
}

#[cfg(windows)]
fn main() {
    http::prepara();
    finestra::apri();
}

/// Fuori da Windows: la stessa pagina su http://127.0.0.1:PORTA, con gli stessi comandi, per le prove.
#[cfg(not(windows))]
fn main() {
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    http::prepara();
    let porta = std::env::var("ULTRACERT_PORTA").unwrap_or("0".into());
    let ascolto = std::net::TcpListener::bind(format!("127.0.0.1:{porta}")).expect("porta occupata");
    let qui = format!("http://{}", ascolto.local_addr().unwrap());
    println!("{qui}");
    for filo in ascolto.incoming().flatten() {
        let mia = format!("origin: {qui}");
        std::thread::spawn(move || -> std::io::Result<()> {
            let mut lettore = BufReader::new(filo.try_clone()?);
            let (mut riga, mut lunghezza, mut fidato) = (String::new(), 0, false);
            lettore.read_line(&mut riga)?;
            loop {
                let mut testata = String::new();
                lettore.read_line(&mut testata)?;
                if testata.trim().is_empty() {
                    break;
                }
                /* i comandi arrivano solo da questa pagina, non da un altro sito aperto nello stesso browser */
                fidato |= testata.trim().eq_ignore_ascii_case(&mia);
                if let Some(n) = testata.to_ascii_lowercase().strip_prefix("content-length:") {
                    lunghezza = n.trim().parse().unwrap_or(0);
                }
            }
            let via = riga.split(' ').nth(1).unwrap_or("/").split(['?', '#']).next().unwrap_or("/").to_string();
            let (stato, corpo) = if riga.starts_with("POST") && !fidato {
                (403, vec![])
            } else if riga.starts_with("POST /esegui") {
                let mut corpo = vec![0; lunghezza];
                lettore.read_exact(&mut corpo)?;
                let domanda: Value = serde_json::from_slice(&corpo).unwrap_or_default();
                let esito = esegui_comando(testo(&domanda, "comando"), &domanda["dati"]);
                (200, match esito { Ok(v) => json!({"ok": v}), Err(e) => json!({"errore": e}) }.to_string().into_bytes())
            } else {
                let file = format!("{}/ui{}", env!("CARGO_MANIFEST_DIR"), if via == "/" { "/index.html" } else { &via });
                if via.contains("..") { (404, vec![]) } else { std::fs::read(file).map_or((404, vec![]), |f| (200, f)) }
            };
            let tipo = match via.rsplit('.').next() {
                Some("js") => "text/javascript",
                Some("css") => "text/css",
                Some("webp") => "image/webp",
                Some("woff2") => "font/woff2",
                _ => "text/html; charset=utf-8",
            };
            let mut filo = filo;
            write!(filo, "HTTP/1.1 {stato} -\r\nContent-Type: {tipo}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", corpo.len())?;
            filo.write_all(&corpo)
        });
    }
}
