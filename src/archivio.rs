//! L'archivio dei certificati di Windows. Altrove non c'è, e la pagina non ne mostra la scheda.
#[cfg(windows)]
pub use su_windows::{apri_nel_browser, esegui};

#[cfg(not(windows))]
pub fn esegui(comando: &str, _: &serde_json::Value) -> crate::Esito {
    Err(format!("{comando}: funziona solo su Windows"))
}

#[cfg(windows)]
mod su_windows {
    use crate::{Esito, b64, byte, testo};
    use schannel::{RawPointer, cert_context::CertContext, cert_store::{CertAdd, CertStore, CertStoreBuilder, Memory, PfxImportOptions}};
    use serde_json::{Value, json};
    use std::{io, ptr};
    use windows_sys::Win32::{Security::Cryptography::*, UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL}};

    pub fn esegui(comando: &str, dati: &Value) -> Esito {
        match comando {
            "scegli_cartella" => Ok(json!(rfd::FileDialog::new().pick_folder().map(|c| c.display().to_string()))),
            "archivio" => elenca(dati),
            "archivio_metti" => metti(dati),
            "archivio_togli" => cerca(dati, true)?.delete().map_err(spiega).map(|_| Value::Null),
            "archivio_esporta" => esporta(dati),
            "archivio_firma" => firma(dati),
            "fiducia" => fiducia(dati),
            _ => Err(format!("Comando sconosciuto: {comando}")),
        }
    }

    pub fn apri_nel_browser(url: &str) {
        if url.starts_with("https://") || url.starts_with("http://") {
            let largo: Vec<u16> = url.encode_utf16().chain([0]).collect();
            unsafe { ShellExecuteW(ptr::null_mut(), windows_sys::core::w!("open"), largo.as_ptr(), ptr::null(), ptr::null(), SW_SHOWNORMAL) };
        }
    }

    fn spiega(e: io::Error) -> String {
        match e.raw_os_error().map(|c| c as u32) {
            Some(5 | 0x8007_0005) => "Windows non lo permette: per l’archivio del computer avvia Ultracert-inator come amministratore".into(),
            Some(0x8010_006e | 0x8009_0036 | 1223 | 0x8007_04c7) => "Operazione annullata".into(),
            Some(86 | 0x8007_0056) => "Password errata".into(),
            _ => e.to_string(),
        }
    }

    fn apri(dati: &Value, per_scrivere: bool) -> Result<CertStore, String> {
        let nome = testo(dati, "nome");
        let mut modo = CertStoreBuilder::new();
        if !per_scrivere {
            modo.read_only();
        }
        if testo(dati, "dove") == "computer" { modo.open_local_machine(nome) } else { modo.open_current_user(nome) }.map_err(spiega)
    }

    fn cerca(dati: &Value, per_scrivere: bool) -> Result<CertContext, String> {
        let der = byte(dati, "der")?;
        apri(dati, per_scrivere)?.certs().find(|c| c.to_der() == der).ok_or_else(|| "Il certificato non è più nell’archivio".into())
    }

    fn elenca(dati: &Value) -> Esito {
        let voci = apri(dati, false)?.certs().map(|c| json!({"der": b64(c.to_der()), "chiave": ha_chiave(&c), "titolo": c.friendly_name().unwrap_or_default()})).collect();
        Ok(Value::Array(voci))
    }

    fn ha_chiave(c: &CertContext) -> bool {
        let mut lunghezza = 0;
        unsafe { CertGetCertificateContextProperty(c.as_ptr().cast(), CERT_KEY_PROV_INFO_PROP_ID, ptr::null_mut(), &mut lunghezza) != 0 }
    }

    /// Un certificato da solo (`der`), oppure con la sua chiave (`pfx` e `password`).
    fn metti(dati: &Value) -> Esito {
        let mut archivio = apri(dati, true)?;
        if testo(dati, "pfx").is_empty() {
            let cert = CertContext::new(&byte(dati, "der")?).map_err(spiega)?;
            archivio.add_cert(&cert, CertAdd::ReplaceExisting).map_err(spiega)?;
            return Ok(Value::Null);
        }
        let mut modo = PfxImportOptions::new();
        modo.password(testo(dati, "password")).exportable_private_key(dati["esportabile"] == true).machine_keyset(testo(dati, "dove") == "computer");
        for cert in modo.import(&byte(dati, "pfx")?).map_err(spiega)?.certs() {
            archivio.add_cert(&cert, CertAdd::ReplaceExisting).map_err(spiega)?;
        }
        Ok(Value::Null)
    }

    /// Un PFX; se la chiave non è esportabile Windows lo fa senza chiave, e la pagina se ne accorge aprendolo.
    fn esporta(dati: &Value) -> Esito {
        let mut solo = Memory::new().map_err(spiega)?.into_store();
        solo.add_cert(&cerca(dati, false)?, CertAdd::Always).map_err(spiega)?;
        solo.export_pkcs12(testo(dati, "password")).map(|pfx| json!(b64(pfx))).map_err(spiega)
    }

    /// Firma un'impronta con la chiave di un certificato, senza che la chiave esca da Windows o dalla smart card.
    /// shortcut: solo chiavi CNG, aggiungere CryptSignHash se serve una smart card con il solo CSP di una volta
    fn firma(dati: &Value) -> Esito {
        struct Chiave(NCRYPT_KEY_HANDLE, i32);
        impl Drop for Chiave {
            fn drop(&mut self) {
                if self.1 != 0 {
                    unsafe { NCryptFreeObject(self.0) };
                }
            }
        }
        let (cert, impronta) = (cerca(dati, false)?, byte(dati, "impronta")?);
        let (mut chiave, mut tipo) = (Chiave(0, 0), 0);
        if unsafe { CryptAcquireCertificatePrivateKey(cert.as_ptr().cast(), CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, ptr::null(), &mut chiave.0, &mut tipo, &mut chiave.1) } == 0 {
            return Err(format!("Windows non apre la chiave: {}", spiega(io::Error::last_os_error())));
        }
        let hash = match impronta.len() {
            20 => BCRYPT_SHA1_ALGORITHM,
            32 => BCRYPT_SHA256_ALGORITHM,
            48 => BCRYPT_SHA384_ALGORITHM,
            64 => BCRYPT_SHA512_ALGORITHM,
            _ => return Err("Impronta non valida".into()),
        };
        let pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash };
        let pss = BCRYPT_PSS_PADDING_INFO { pszAlgId: hash, cbSalt: impronta.len() as u32 };
        let (riempimento, modo): (*const core::ffi::c_void, _) = match testo(dati, "tipo") {
            "RSA" => ((&raw const pkcs1).cast(), NCRYPT_PAD_PKCS1_FLAG),
            "PSS" => ((&raw const pss).cast(), NCRYPT_PAD_PSS_FLAG),
            _ => (ptr::null(), 0),
        };
        let (mut esito, mut lunghezza) = (vec![0; 1024], 0);
        match unsafe { NCryptSignHash(chiave.0, riempimento, impronta.as_ptr(), impronta.len() as u32, esito.as_mut_ptr(), esito.len() as u32, &mut lunghezza, modo) } {
            0 => {
                esito.truncate(lunghezza as usize);
                Ok(json!(b64(esito)))
            }
            errore => Err(format!("Windows non ha firmato: {}", spiega(io::Error::from_raw_os_error(errore)))),
        }
    }

    const PROBLEMI: [(u32, &str); 11] = [
        (CERT_TRUST_IS_NOT_TIME_VALID, "un certificato è scaduto o non ancora valido"),
        (CERT_TRUST_IS_REVOKED, "un certificato è stato revocato"),
        (CERT_TRUST_IS_NOT_SIGNATURE_VALID, "una firma non è valida"),
        (CERT_TRUST_IS_NOT_VALID_FOR_USAGE, "un certificato non vale per questo uso"),
        (CERT_TRUST_IS_UNTRUSTED_ROOT, "la CA radice non è fra quelle fidate"),
        (CERT_TRUST_IS_PARTIAL_CHAIN, "manca il certificato di una CA"),
        (CERT_TRUST_INVALID_BASIC_CONSTRAINTS, "un certificato della catena non è di una CA"),
        (CERT_TRUST_INVALID_NAME_CONSTRAINTS | CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT | CERT_TRUST_HAS_EXCLUDED_NAME_CONSTRAINT, "la CA non può emettere per questi nomi"),
        (CERT_TRUST_HAS_WEAK_SIGNATURE, "una firma usa un algoritmo troppo debole"),
        (CERT_TRUST_IS_EXPLICIT_DISTRUST, "un certificato è fra quelli non attendibili"),
        (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION, "non è stato possibile controllare la revoca"),
    ];

    /// Il giudizio di Windows su `catena`, con le sue CA fidate; restituisce anche la catena che ha costruito.
    fn fiducia(dati: &Value) -> Esito {
        let mut altri = Memory::new().map_err(spiega)?;
        let mut primo = None;
        for der in dati["catena"].as_array().into_iter().flatten() {
            let cert = altri.add_encoded_certificate(&byte(&json!({"x": der}), "x")?).map_err(spiega)?;
            primo.get_or_insert(cert);
        }
        let (primo, altri) = (primo.ok_or("Manca il certificato")?, altri.into_store());
        let domanda = CERT_CHAIN_PARA { cbSize: size_of::<CERT_CHAIN_PARA>() as u32, ..Default::default() };
        let revoca = if dati["revoca"] == true { CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT } else { 0 };
        let mut esito = ptr::null_mut();
        unsafe {
            if CertGetCertificateChain(ptr::null_mut(), primo.as_ptr().cast(), ptr::null(), altri.as_ptr().cast(), &domanda, revoca, ptr::null(), &mut esito) == 0 {
                return Err(spiega(io::Error::last_os_error()));
            }
            let (errori, mut catena) = ((*esito).TrustStatus.dwErrorStatus, vec![]);
            if (*esito).cChain > 0 {
                let semplice = &**(*esito).rgpChain;
                for elemento in std::slice::from_raw_parts(semplice.rgpElement, semplice.cElement as usize) {
                    let cert = &*(**elemento).pCertContext;
                    catena.push(b64(std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize)));
                }
            }
            CertFreeCertificateChain(esito);
            let problemi: Vec<_> = PROBLEMI.iter().filter(|p| errori & p.0 != 0).map(|p| p.1).collect();
            Ok(json!({"fidata": errori == 0, "problemi": problemi, "codice": format!("0x{errori:08X}"), "catena": catena}))
        }
    }
}
