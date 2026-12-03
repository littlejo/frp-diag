//! MTP/PTP — sous-ensemble en lecture seule : la seule opération émise est
//! `GetDeviceInfo` (0x1001), qui ne modifie rien et n'ouvre pas de session.
//!
//! Références : PIMA 15740 (PTP) et USB Still Image Capture Device Definition
//! (format des conteneurs bulk), MTP 1.1 (jeu de données DeviceInfo),
//! libgphoto2 `camlibs/ptp2/ptp.c` (`ptp_usb_sendreq`, `ptp_usb_getdata`,
//! `ptp_unpack_DI`), AOSP `frameworks/av/media/mtp/MtpServer.cpp`.
//!
//! Tous les entiers sont en little-endian.
//!
//! Vérifié dans AOSP `android12-release` :
//! - `MtpServer::handleRequest` traite `GET_DEVICE_INFO` sans vérifier
//!   `mSessionOpen` : l'opération est servie hors session ; le TransactionID
//!   de la requête est recopié dans les conteneurs de données et de réponse.
//! - `MtpService.startServer` passe `Build.MANUFACTURER`, `Build.MODEL` et
//!   DeviceVersion = "1.0" (PAS la version d'Android) ; le SerialNumber est un
//!   identifiant aléatoire stocké dans les préférences `mtp-cfg` (pas le n° de
//!   série matériel).
//! - `MtpFfsHandle::write` envoie un ZLP si la phase de données est multiple de
//!   la taille de paquet.
//!
//! Observé sur Galaxy A33 SM-A336B (Android 12, assistant FRP, 2026-12-03) :
//! le répondeur Samsung sert GetDeviceInfo hors session, mais diffère d'AOSP :
//! DeviceVersion = build complet (`A336BXXU4CWB2`), VendorExtensionDesc =
//! `microsoft.com: 1.0; samsung.com/kies: 6.0; samsung.com/devicestatus: 1;`,
//! opérations vendeur 0x95C1‑0x95C5 et 0x9501‑0x9503, SerialNumber de 32
//! caractères hexadécimaux (identifiant, masqué dans les fixtures).

use std::time::Duration;

use frp_transport::{Transport, TransportError};
use serde::Serialize;

pub const CONTAINER_HEADER_LEN: usize = 12;
pub const TYPE_COMMAND: u16 = 1;
pub const TYPE_DATA: u16 = 2;
pub const TYPE_RESPONSE: u16 = 3;
pub const TYPE_EVENT: u16 = 4;

pub const OP_GET_DEVICE_INFO: u16 = 0x1001;
pub const RESP_OK: u16 = 0x2001;

/// Identifiant de transaction hors session (PTP : GetDeviceInfo peut être
/// émis sans session ouverte, avec SessionID et TransactionID à 0).
pub const TRANSACTION_ID: u32 = 0;

pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Garde-fou : un DeviceInfo fait typiquement moins de 2 Kio.
pub const MAX_CONTAINER_LEN: usize = 1 << 20;

/// Seule requête encodable par ce crate.
pub fn encode_get_device_info() -> Vec<u8> {
    let mut v = Vec::with_capacity(CONTAINER_HEADER_LEN);
    v.extend_from_slice(&(CONTAINER_HEADER_LEN as u32).to_le_bytes());
    v.extend_from_slice(&TYPE_COMMAND.to_le_bytes());
    v.extend_from_slice(&OP_GET_DEVICE_INFO.to_le_bytes());
    v.extend_from_slice(&TRANSACTION_ID.to_le_bytes());
    v
}

#[derive(Debug, thiserror::Error)]
pub enum MtpError {
    #[error("{step} : {source}")]
    Transport { step: &'static str, source: TransportError },
    #[error("conteneur invalide : {0}")]
    BadContainer(String),
    #[error("réponse MTP 0x{code:04x} ({name})")]
    Response { code: u16, name: &'static str },
    #[error("DeviceInfo invalide : {0}")]
    Dataset(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub kind: u16,
    pub code: u16,
    pub transaction_id: u32,
    pub payload: Vec<u8>,
}

/// Lit un conteneur complet, éventuellement réparti sur plusieurs transferts.
/// Un ZLP isolé (après une phase de données multiple de la taille de paquet)
/// est ignoré s'il précède le conteneur.
pub fn read_container<T: Transport>(t: &mut T, step: &'static str) -> Result<Container, MtpError> {
    let mut buf = Vec::new();
    let mut zlps = 0;
    loop {
        let chunk = t
            .read(16 * 1024, TIMEOUT)
            .map_err(|source| MtpError::Transport { step, source })?;
        if chunk.is_empty() {
            if buf.is_empty() && zlps == 0 {
                zlps += 1;
                continue;
            }
            if buf.is_empty() {
                return Err(MtpError::BadContainer("transferts vides répétés".into()));
            }
        }
        buf.extend_from_slice(&chunk);
        if buf.len() >= CONTAINER_HEADER_LEN {
            let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
            if !(CONTAINER_HEADER_LEN..=MAX_CONTAINER_LEN).contains(&len) {
                return Err(MtpError::BadContainer(format!("longueur {len}")));
            }
            if buf.len() >= len {
                if buf.len() > len {
                    return Err(MtpError::BadContainer(format!("{} octets en trop", buf.len() - len)));
                }
                return Ok(Container {
                    kind: u16::from_le_bytes([buf[4], buf[5]]),
                    code: u16::from_le_bytes([buf[6], buf[7]]),
                    transaction_id: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
                    payload: buf[CONTAINER_HEADER_LEN..].to_vec(),
                });
            }
        }
        if chunk.is_empty() {
            return Err(MtpError::BadContainer(format!(
                "conteneur tronqué ({} octets)",
                buf.len()
            )));
        }
    }
}

pub fn response_name(code: u16) -> &'static str {
    match code {
        0x2001 => "OK",
        0x2002 => "General_Error",
        0x2003 => "Session_Not_Open",
        0x2005 => "Operation_Not_Supported",
        0x2019 => "Device_Busy",
        0x201D => "Invalid_Parameter",
        _ => "?",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub standard_version: u16,
    pub vendor_extension_id: u32,
    pub vendor_extension_version: u16,
    pub vendor_extension_desc: String,
    pub functional_mode: u16,
    pub operations_supported: Vec<u16>,
    pub events_supported: Vec<u16>,
    pub device_properties_supported: Vec<u16>,
    pub capture_formats: Vec<u16>,
    pub playback_formats: Vec<u16>,
    pub manufacturer: String,
    pub model: String,
    pub device_version: String,
    pub serial_number: String,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], MtpError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.b.len());
        let end = end.ok_or_else(|| MtpError::Dataset(format!("{what} : fin de données à l'octet {}", self.pos)))?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u16(&mut self, what: &str) -> Result<u16, MtpError> {
        Ok(u16::from_le_bytes(self.take(2, what)?.try_into().unwrap()))
    }
    fn u32(&mut self, what: &str) -> Result<u32, MtpError> {
        Ok(u32::from_le_bytes(self.take(4, what)?.try_into().unwrap()))
    }
    fn u16_array(&mut self, what: &str) -> Result<Vec<u16>, MtpError> {
        let n = self.u32(what)? as usize;
        if n > 4096 {
            return Err(MtpError::Dataset(format!("{what} : {n} éléments")));
        }
        (0..n).map(|_| self.u16(what)).collect()
    }
    /// Chaîne PTP : u8 = nombre d'unités UTF‑16 (NUL final compris), puis UTF‑16LE.
    fn string(&mut self, what: &str) -> Result<String, MtpError> {
        let n = self.take(1, what)?[0] as usize;
        let raw = self.take(n * 2, what)?;
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let units = units.split(|&u| u == 0).next().unwrap_or(&[]);
        Ok(String::from_utf16_lossy(units))
    }
}

pub fn parse_device_info(b: &[u8]) -> Result<DeviceInfo, MtpError> {
    let mut r = Reader { b, pos: 0 };
    Ok(DeviceInfo {
        standard_version: r.u16("StandardVersion")?,
        vendor_extension_id: r.u32("VendorExtensionID")?,
        vendor_extension_version: r.u16("VendorExtensionVersion")?,
        vendor_extension_desc: r.string("VendorExtensionDesc")?,
        functional_mode: r.u16("FunctionalMode")?,
        operations_supported: r.u16_array("OperationsSupported")?,
        events_supported: r.u16_array("EventsSupported")?,
        device_properties_supported: r.u16_array("DevicePropertiesSupported")?,
        capture_formats: r.u16_array("CaptureFormats")?,
        playback_formats: r.u16_array("PlaybackFormats")?,
        manufacturer: r.string("Manufacturer")?,
        model: r.string("Model")?,
        device_version: r.string("DeviceVersion")?,
        serial_number: r.string("SerialNumber")?,
    })
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MtpProbe {
    pub info: Option<DeviceInfo>,
    pub error: Option<String>,
    /// Code de la réponse finale (0x2001 = OK).
    pub response_code: Option<u16>,
    pub data_len: Option<usize>,
}

/// Émet `GetDeviceInfo` et lit la phase de données puis la réponse.
pub fn get_device_info<T: Transport>(mut t: T) -> MtpProbe {
    let mut out = MtpProbe::default();
    let res = (|| -> Result<(), MtpError> {
        t.write(&encode_get_device_info(), TIMEOUT)
            .map_err(|source| MtpError::Transport {
                step: "GetDeviceInfo",
                source,
            })?;
        let first = read_container(&mut t, "GetDeviceInfo (données)")?;
        if first.kind == TYPE_RESPONSE {
            out.response_code = Some(first.code);
            return Err(MtpError::Response {
                code: first.code,
                name: response_name(first.code),
            });
        }
        if first.kind != TYPE_DATA || first.code != OP_GET_DEVICE_INFO {
            return Err(MtpError::BadContainer(format!(
                "attendu données 0x1001, reçu type {} code 0x{:04x}",
                first.kind, first.code
            )));
        }
        out.data_len = Some(first.payload.len());
        let parsed = parse_device_info(&first.payload);
        let resp = read_container(&mut t, "GetDeviceInfo (réponse)")?;
        out.response_code = Some(resp.code);
        if resp.kind != TYPE_RESPONSE || resp.code != RESP_OK {
            return Err(MtpError::Response {
                code: resp.code,
                name: response_name(resp.code),
            });
        }
        out.info = Some(parsed?);
        Ok(())
    })();
    if let Err(e) = res {
        out.error = Some(e.to_string());
    }
    out
}

/// Construction de jeux de données pour les tests.
pub mod testutil {
    use super::*;

    pub fn put_string(v: &mut Vec<u8>, s: &str) {
        if s.is_empty() {
            v.push(0);
            return;
        }
        let units: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        v.push(units.len() as u8);
        for u in units {
            v.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn put_array(v: &mut Vec<u8>, a: &[u16]) {
        v.extend_from_slice(&(a.len() as u32).to_le_bytes());
        for x in a {
            v.extend_from_slice(&x.to_le_bytes());
        }
    }

    pub fn device_info(model: &str, version: &str, serial: &str) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&100u16.to_le_bytes());
        v.extend_from_slice(&6u32.to_le_bytes());
        v.extend_from_slice(&100u16.to_le_bytes());
        put_string(&mut v, "microsoft.com: 1.0; android.com: 1.0;");
        v.extend_from_slice(&0u16.to_le_bytes());
        put_array(&mut v, &[0x1001, 0x1002, 0x1003, 0x1004, 0x1005]);
        put_array(&mut v, &[0x4002, 0x4003]);
        put_array(&mut v, &[0xd401, 0xd402]);
        put_array(&mut v, &[]);
        put_array(&mut v, &[0x3000, 0x3001]);
        put_string(&mut v, "samsung");
        put_string(&mut v, model);
        put_string(&mut v, version);
        put_string(&mut v, serial);
        v
    }

    pub fn container(kind: u16, code: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = ((CONTAINER_HEADER_LEN + payload.len()) as u32).to_le_bytes().to_vec();
        v.extend_from_slice(&kind.to_le_bytes());
        v.extend_from_slice(&code.to_le_bytes());
        v.extend_from_slice(&TRANSACTION_ID.to_le_bytes());
        v.extend_from_slice(payload);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use frp_transport::{Direction, Event, ReplayTransport, Transcript};

    fn ev(dir: Direction, data: Vec<u8>) -> Event {
        Event { dir, data, error: None }
    }

    #[test]
    fn command_encoding() {
        assert_eq!(encode_get_device_info(), [12, 0, 0, 0, 1, 0, 0x01, 0x10, 0, 0, 0, 0]);
    }

    #[test]
    fn parses_device_info_dataset() {
        let di = parse_device_info(&device_info("SM-A336B", "1.0", "RZTEST")).unwrap();
        assert_eq!(di.model, "SM-A336B");
        assert_eq!(di.manufacturer, "samsung");
        assert_eq!(di.device_version, "1.0");
        assert_eq!(di.serial_number, "RZTEST");
        assert_eq!(di.operations_supported.len(), 5);
        assert!(di.vendor_extension_desc.contains("android.com"));
    }

    #[test]
    fn truncated_dataset_is_an_error() {
        let d = device_info("SM-A336B", "1.0", "X");
        assert!(parse_device_info(&d[..d.len() - 3]).is_err());
    }

    #[test]
    fn full_exchange_split_over_transfers() {
        let data = container(TYPE_DATA, OP_GET_DEVICE_INFO, &device_info("SM-A336B", "1.0", "RZ"));
        let (a, b) = data.split_at(40);
        let tr = Transcript {
            comment: None,
            events: vec![
                ev(Direction::Out, encode_get_device_info()),
                ev(Direction::In, a.to_vec()),
                ev(Direction::In, b.to_vec()),
                ev(Direction::In, container(TYPE_RESPONSE, RESP_OK, &[])),
            ],
        };
        let mut t = ReplayTransport::new(tr);
        let p = get_device_info(&mut t);
        assert_eq!(p.error, None);
        assert_eq!(p.info.unwrap().model, "SM-A336B");
        assert_eq!(p.response_code, Some(RESP_OK));
        assert!(t.is_finished());
    }

    #[test]
    fn zlp_before_response_is_skipped() {
        let tr = Transcript {
            comment: None,
            events: vec![
                ev(Direction::Out, encode_get_device_info()),
                ev(
                    Direction::In,
                    container(TYPE_DATA, OP_GET_DEVICE_INFO, &device_info("M", "V", "S")),
                ),
                ev(Direction::In, vec![]),
                ev(Direction::In, container(TYPE_RESPONSE, RESP_OK, &[])),
            ],
        };
        let mut t = ReplayTransport::new(tr);
        assert!(get_device_info(&mut t).info.is_some());
        assert!(t.is_finished());
    }

    #[test]
    fn device_refusal_is_reported() {
        let tr = Transcript {
            comment: None,
            events: vec![
                ev(Direction::Out, encode_get_device_info()),
                ev(Direction::In, container(TYPE_RESPONSE, 0x2019, &[])),
            ],
        };
        let mut t = ReplayTransport::new(tr);
        let p = get_device_info(&mut t);
        assert!(p.info.is_none());
        assert_eq!(p.response_code, Some(0x2019));
        assert!(p.error.unwrap().contains("Device_Busy"));
        assert!(t.is_finished(), "aucune autre commande ne doit suivre un refus");
    }
}
