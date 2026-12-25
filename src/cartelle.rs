//! Ricerca di certificati e chiavi nelle cartelle. Qui si scelgono i file; a leggerli ci pensa la pagina.
use crate::{Esito, b64, testo};
use serde_json::{Value, json};
use std::{fs, path::{Path, PathBuf}};

const ESTENSIONI: [&str; 18] = ["pem", "crt", "cer", "der", "key", "pfx", "p12", "jks", "keystore", "truststore", "jceks", "p7b", "p7c", "csr", "req", "crl", "ovpn", "pub"];
const GRANDE: u64 = 1 << 20;
const TANTI: usize = 5000;

pub fn cerca(dati: &Value) -> Esito {
    let inizio = PathBuf::from(testo(dati, "percorso").trim().trim_matches('"'));
    if !inizio.is_dir() {
        return Err(format!("{}: la cartella non esiste", inizio.display()));
    }
    let (mut da_vedere, mut trovati, mut negate, mut viste) = (vec![inizio], vec![], 0, 0);
    while let Some(cartella) = da_vedere.pop() {
        let Ok(voci) = fs::read_dir(&cartella) else { negate += 1; continue };
        viste += 1;
        for voce in voci.flatten() {
            /* i collegamenti non si seguono: potrebbero tornare indietro all'infinito */
            let Ok(tipo) = voce.file_type() else { continue };
            let via = voce.path();
            if tipo.is_dir() {
                da_vedere.push(via);
            } else if tipo.is_file() && interessa(&via) && voce.metadata().is_ok_and(|m| m.len() > 0 && m.len() <= GRANDE) {
                match fs::read(&via) {
                    Ok(contenuto) => trovati.push(json!({"percorso": via.display().to_string(), "dati": b64(contenuto)})),
                    Err(_) => negate += 1,
                }
                if trovati.len() == TANTI {
                    return Ok(json!({"file": trovati, "cartelle": viste, "negate": negate, "troppi": true}));
                }
            }
        }
    }
    Ok(json!({"file": trovati, "cartelle": viste, "negate": negate}))
}

fn interessa(via: &Path) -> bool {
    via.extension().and_then(|e| e.to_str()).is_some_and(|e| ESTENSIONI.contains(&e.to_ascii_lowercase().as_str()))
}

/// I file passati al programma: «Apri con», oppure trascinati sull'icona.
pub fn avvio() -> Esito {
    let file: Vec<_> = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .filter(|via| fs::metadata(via).is_ok_and(|m| m.is_file() && m.len() < 200 << 20))
        .filter_map(|via| Some(json!({"nome": via.file_name()?.to_string_lossy(), "dati": b64(fs::read(&via).ok()?)})))
        .collect();
    Ok(json!({"file": file, "windows": cfg!(windows), "casa": std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default()}))
}

#[cfg(test)]
mod prove {
    use super::*;

    #[test]
    fn trova_solo_i_file_giusti() {
        let base = std::env::temp_dir().join(format!("ultracert-{}", std::process::id()));
        fs::create_dir_all(base.join("a/b")).unwrap();
        for (nome, contenuto) in [("uno.PEM", "x"), ("a/due.crt", "y"), ("a/b/tre.txt", "z"), ("a/b/vuoto.key", "")] {
            fs::write(base.join(nome), contenuto).unwrap();
        }
        let esito = cerca(&json!({"percorso": format!("\"{}\"", base.display())})).unwrap();
        fs::remove_dir_all(&base).unwrap();
        assert_eq!((esito["file"].as_array().unwrap().len(), &esito["cartelle"]), (2, &json!(3)));
        assert!(cerca(&json!({"percorso": "/questa/non/esiste"})).is_err());
    }
}
