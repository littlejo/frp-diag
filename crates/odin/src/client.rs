//! Client Odin en lecture seule, avec automate d'état.

use std::time::Duration;

use frp_transport::{Transport, TransportError};
use serde::Serialize;

use crate::packet::{self, DUMP_BLOCK_LEN, RESPONSE_FAIL, RESPONSE_LEN, Request};

/// Délai de réponse au handshake (Heimdall : 1000 ms).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
/// Heimdall prévient que « certains appareils mettent jusqu'à 2 minutes » à
/// répondre à BeginSession.
pub const BEGIN_SESSION_TIMEOUT: Duration = Duration::from_secs(120);
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
pub const DVIF_TIMEOUT: Duration = Duration::from_secs(3);
/// Lecture du ZLP éventuel après le dernier bloc (Heimdall
/// `kEmptyTransferAfter`, Thor `ReadZLP` dans un try/catch).
pub const ZLP_TIMEOUT: Duration = Duration::from_millis(200);
/// Taille maximale acceptée pour un dump (PIT ≈ 0x4000 en pratique).
pub const MAX_DUMP_LEN: u32 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum OdinError {
    #[error("{step} : {source}")]
    Transport { step: &'static str, source: TransportError },
    #[error("handshake : réponse inattendue {0:?} (attendu \"LOKE\")")]
    BadHandshake(String),
    #[error("{step} : l'appareil a signalé un échec (code 0x{code:08x})")]
    DeviceFailure { step: &'static str, code: u32 },
    #[error("{step} : réponse inattendue {got}")]
    Unexpected { step: &'static str, got: String },
    #[error("opération {op} interdite dans l'état {state:?}")]
    State { op: &'static str, state: State },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum State {
    /// Interface ouverte, rien n'a été envoyé.
    Fresh,
    /// `DVIF` envoyé, handshake pas encore fait.
    DvifQueried,
    /// ODIN/LOKE échangé.
    Handshaken,
    /// BeginSession accepté.
    InSession,
    /// EndSession envoyé.
    Closed,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct SessionInfo {
    /// Valeur brute renvoyée par BeginSession.
    pub raw: u32,
    /// Version de protocole du bootloader (octets 6‑7, cf. Thor `VersionStruct`).
    /// Si l'on annonce une version inférieure à celle du bootloader, c'est
    /// notre version qui revient (samsung-docs `Session.md`).
    pub protocol_version: u16,
    /// Bit 0x8000 : le bootloader accepte des données LZ4 brutes.
    pub lz4_supported: bool,
    /// 0 = la taille de paquet ne peut pas être négociée (protocole v1).
    pub packet_size_negotiable: bool,
}

impl SessionInfo {
    pub fn from_raw(raw: u32) -> Self {
        Self {
            raw,
            protocol_version: (raw >> 16) as u16,
            lz4_supported: raw & 0x8000 != 0,
            packet_size_negotiable: raw != 0,
        }
    }
}

pub struct OdinClient<T: Transport> {
    t: T,
    state: State,
}

impl<T: Transport> OdinClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            t: transport,
            state: State::Fresh,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn into_inner(self) -> T {
        self.t
    }

    fn require(&self, op: &'static str, ok: &[State]) -> Result<(), OdinError> {
        if ok.contains(&self.state) {
            Ok(())
        } else {
            Err(OdinError::State { op, state: self.state })
        }
    }

    fn write(&mut self, step: &'static str, data: &[u8], timeout: Duration) -> Result<(), OdinError> {
        self.t
            .write(data, timeout)
            .map_err(|source| OdinError::Transport { step, source })
    }

    fn read(&mut self, step: &'static str, max: usize, timeout: Duration) -> Result<Vec<u8>, OdinError> {
        self.t
            .read(max, timeout)
            .map_err(|source| OdinError::Transport { step, source })
    }

    /// Envoie une requête de contrôle et valide la réponse de 8 octets.
    /// Renvoie la valeur (second u32).
    fn control(&mut self, req: Request, timeout: Duration) -> Result<u32, OdinError> {
        let step = req.name();
        self.write(step, &req.encode(), CONTROL_TIMEOUT)?;
        let resp = self.read(step, RESPONSE_LEN, timeout)?;
        let (ty, val) = packet::decode_response(&resp).ok_or_else(|| OdinError::Unexpected {
            step,
            got: format!("{} octets", resp.len()),
        })?;
        if ty == RESPONSE_FAIL {
            return Err(OdinError::DeviceFailure { step, code: val });
        }
        if ty != req.response_type() {
            return Err(OdinError::Unexpected {
                step,
                got: format!("type 0x{ty:02x}"),
            });
        }
        Ok(val)
    }

    /// Commande texte `DVIF` (avant handshake). Renvoie la réponse brute.
    ///
    /// EXPÉRIMENTAL : documentée uniquement par samsung-docs (`Commands.md`),
    /// absente de Heimdall et Thor.
    pub fn query_dvif(&mut self) -> Result<String, OdinError> {
        self.require("DVIF", &[State::Fresh])?;
        self.write("DVIF", b"DVIF", CONTROL_TIMEOUT)?;
        self.state = State::DvifQueried;
        let mut out = Vec::new();
        // Observé sur SM-A336B : un seul transfert « @#…@# ». samsung-docs évoque
        // un second segment possible : une fois un segment fermé, on attend
        // brièvement une suite éventuelle au lieu du délai complet.
        let mut timeout = DVIF_TIMEOUT;
        loop {
            match self.t.read(2048, timeout) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => {
                    out.extend_from_slice(&chunk);
                    if out.len() > 8192 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&out);
                    if text.matches("@#").count() >= 2 && text.trim_end_matches('\0').ends_with("@#") {
                        timeout = ZLP_TIMEOUT;
                    }
                }
                Err(TransportError::Timeout(_)) if !out.is_empty() => break,
                Err(source) => return Err(OdinError::Transport { step: "DVIF", source }),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Handshake ODIN → LOKE (Heimdall `InitialiseProtocol`, Thor `Handshake`).
    pub fn handshake(&mut self) -> Result<(), OdinError> {
        self.require("handshake", &[State::Fresh, State::DvifQueried])?;
        self.write("handshake", b"ODIN", HANDSHAKE_TIMEOUT)?;
        let resp = self.read("handshake", 64, HANDSHAKE_TIMEOUT)?;
        if resp != b"LOKE" {
            return Err(OdinError::BadHandshake(String::from_utf8_lossy(&resp).into_owned()));
        }
        self.state = State::Handshaken;
        Ok(())
    }

    /// BeginSession (0x64/0x00). Contrairement à Heimdall et Thor, n'envoie
    /// PAS ensuite « Set File Part Size » (0x64/0x05), inutile hors flash.
    pub fn begin_session(&mut self, protocol_version: u32) -> Result<SessionInfo, OdinError> {
        self.require("BeginSession", &[State::Handshaken])?;
        let raw = self.control(Request::BeginSession { protocol_version }, BEGIN_SESSION_TIMEOUT)?;
        self.state = State::InSession;
        Ok(SessionInfo::from_raw(raw))
    }

    /// Dump générique par blocs de 500 octets (PIT ou devinfo).
    fn dump(&mut self, request: Request, block: fn(u32) -> Request, end: Request) -> Result<Vec<u8>, OdinError> {
        let size = self.control(request, CONTROL_TIMEOUT)?;
        if size == 0 || size > MAX_DUMP_LEN {
            return Err(OdinError::Unexpected {
                step: request.name(),
                got: format!("taille {size}"),
            });
        }
        let size = size as usize;
        let blocks = size.div_ceil(DUMP_BLOCK_LEN);
        let mut data = Vec::with_capacity(size);
        for i in 0..blocks {
            let req = block(i as u32);
            self.write(req.name(), &req.encode(), CONTROL_TIMEOUT)?;
            let chunk = self.read(req.name(), DUMP_BLOCK_LEN, CONTROL_TIMEOUT)?;
            if chunk.is_empty() {
                return Err(OdinError::Unexpected {
                    step: req.name(),
                    got: format!("bloc {i} vide"),
                });
            }
            data.extend_from_slice(&chunk);
        }
        // ZLP éventuel après le dernier bloc : absent ou présent selon les
        // appareils, on l'ignore dans les deux cas.
        match self.t.read(DUMP_BLOCK_LEN, ZLP_TIMEOUT) {
            Ok(extra) if !extra.is_empty() => {
                return Err(OdinError::Unexpected {
                    step: request.name(),
                    got: format!("{} octets en trop après le dernier bloc", extra.len()),
                });
            }
            _ => {}
        }
        data.truncate(size);
        if data.len() != size {
            return Err(OdinError::Unexpected {
                step: request.name(),
                got: format!("{} octets reçus sur {size}", data.len()),
            });
        }
        self.control(end, CONTROL_TIMEOUT)?;
        Ok(data)
    }

    /// Dump de la PIT (0x65/0x01, 0x65/0x02×n, 0x65/0x03).
    pub fn dump_pit(&mut self) -> Result<Vec<u8>, OdinError> {
        self.require("dump_pit", &[State::InSession])?;
        self.dump(Request::PitDumpRequest, Request::PitDumpBlock, Request::PitDumpEnd)
    }

    /// Dump des infos appareil (0x69). EXPÉRIMENTAL.
    pub fn dump_devinfo(&mut self) -> Result<Vec<u8>, OdinError> {
        self.require("dump_devinfo", &[State::InSession])?;
        self.dump(Request::DevInfoRequest, Request::DevInfoBlock, Request::DevInfoEnd)
    }

    /// EndSession (0x67/0x00), sans redémarrage. L'appareil reste en mode
    /// Download ; l'utilisateur le redémarre manuellement.
    pub fn end_session(&mut self) -> Result<(), OdinError> {
        self.require("EndSession", &[State::InSession])?;
        self.control(Request::EndSession, CONTROL_TIMEOUT)?;
        self.state = State::Closed;
        Ok(())
    }
}
