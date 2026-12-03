//! Paquets Odin autorisés par frp-diag.
//!
//! Seules les requêtes de cette enum peuvent être encodées : il n'existe
//! volontairement aucune API d'envoi brut. Chaque variante est documentée avec
//! ses sources et son niveau de vérification.

/// Taille de tous les paquets de contrôle (samsung-docs `Odin.md` : « All
/// non-flash packets should be sent with buffer length 1024 » ; Heimdall
/// `ControlPacket` : `OutboundPacket(1024)` ; Thor : `new byte[1024]`).
pub const CONTROL_PACKET_LEN: usize = 1024;
/// Taille d'une réponse de contrôle : type (u32) + valeur (u32).
pub const RESPONSE_LEN: usize = 8;
/// Taille d'un bloc de dump PIT / devinfo (samsung-docs, Heimdall
/// `ReceiveFilePartPacket::kDataSize`, Thor `BulkRead(500)`).
pub const DUMP_BLOCK_LEN: usize = 500;
/// Type de réponse signalant un échec.
pub const RESPONSE_FAIL: u32 = 0xff;

pub const TYPE_SESSION: u32 = 0x64;
pub const TYPE_PIT: u32 = 0x65;
pub const TYPE_FILE: u32 = 0x66;
pub const TYPE_END: u32 = 0x67;
pub const TYPE_DEVINFO: u32 = 0x69;

/// Version de protocole annoncée dans BeginSession. 4 = valeur du fork
/// Heimdall Grimler (`BeginSessionPacket.h`), la plus éprouvée.
pub const DEFAULT_PROTOCOL_VERSION: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// 0x64/0x00 — ouvre la session et négocie la version de protocole.
    /// Vérifié : Heimdall `BeginSession`, Thor `BeginSession`, samsung-docs.
    BeginSession { protocol_version: u32 },
    /// 0x65/0x01 — demande un dump de la PIT ; réponse = taille.
    /// Vérifié : Heimdall `ReceivePitFile`, Thor `DumpPIT`, samsung-docs.
    PitDumpRequest,
    /// 0x65/0x02 + index — lit un bloc de 500 octets de la PIT.
    /// ATTENTION : 0x65/0x02 signifie « Begin PIT flash » s'il suit 0x65/0x00.
    /// Le client n'autorise cette requête qu'après un `PitDumpRequest` réussi.
    PitDumpBlock(u32),
    /// 0x65/0x03 — termine le dump PIT.
    PitDumpEnd,
    /// 0x69/0x00 — demande un dump des infos appareil ; réponse = taille.
    /// EXPÉRIMENTAL : documenté uniquement par samsung-docs, non implémenté
    /// par Heimdall ni Thor.
    DevInfoRequest,
    /// 0x69/0x01 + index — lit un bloc d'infos appareil. EXPÉRIMENTAL.
    DevInfoBlock(u32),
    /// 0x69/0x02 — termine le dump d'infos appareil. EXPÉRIMENTAL.
    DevInfoEnd,
    /// 0x67/0x00 — ferme la session SANS redémarrer (Heimdall
    /// `EndSession(reboot=false)`, Thor `EndSession`).
    EndSession,
}

impl Request {
    pub fn type_and_command(&self) -> (u32, u32) {
        match self {
            Request::BeginSession { .. } => (TYPE_SESSION, 0x00),
            Request::PitDumpRequest => (TYPE_PIT, 0x01),
            Request::PitDumpBlock(_) => (TYPE_PIT, 0x02),
            Request::PitDumpEnd => (TYPE_PIT, 0x03),
            Request::DevInfoRequest => (TYPE_DEVINFO, 0x00),
            Request::DevInfoBlock(_) => (TYPE_DEVINFO, 0x01),
            Request::DevInfoEnd => (TYPE_DEVINFO, 0x02),
            Request::EndSession => (TYPE_END, 0x00),
        }
    }

    /// Type attendu dans la réponse de contrôle de 8 octets.
    pub fn response_type(&self) -> u32 {
        self.type_and_command().0
    }

    pub fn name(&self) -> &'static str {
        match self {
            Request::BeginSession { .. } => "BeginSession",
            Request::PitDumpRequest => "PitDumpRequest",
            Request::PitDumpBlock(_) => "PitDumpBlock",
            Request::PitDumpEnd => "PitDumpEnd",
            Request::DevInfoRequest => "DevInfoRequest",
            Request::DevInfoBlock(_) => "DevInfoBlock",
            Request::DevInfoEnd => "DevInfoEnd",
            Request::EndSession => "EndSession",
        }
    }

    pub fn encode(&self) -> [u8; CONTROL_PACKET_LEN] {
        let mut buf = [0u8; CONTROL_PACKET_LEN];
        let (t, c) = self.type_and_command();
        buf[0..4].copy_from_slice(&t.to_le_bytes());
        buf[4..8].copy_from_slice(&c.to_le_bytes());
        let arg = match *self {
            Request::BeginSession { protocol_version } => Some(protocol_version),
            Request::PitDumpBlock(i) | Request::DevInfoBlock(i) => Some(i),
            _ => None,
        };
        if let Some(a) = arg {
            buf[8..12].copy_from_slice(&a.to_le_bytes());
        }
        buf
    }
}

/// Commandes Odin connues et **interdites** dans frp-diag, avec la raison.
/// Utilisée par les tests et reprise dans `docs/odin-commands.md`.
pub const FORBIDDEN: &[((u32, u32), &str)] = &[
    (
        (TYPE_SESSION, 0x01),
        "« Flash count reset » (samsung-docs, Thor) / « DeviceType ? » (Heimdall) : sémantique incertaine, modifie potentiellement un compteur",
    ),
    ((TYPE_SESSION, 0x02), "Set Total Bytes : préparation d'un flash"),
    ((TYPE_SESSION, 0x05), "Set File Part Size : uniquement utile au flash"),
    ((TYPE_SESSION, 0x07), "Erase userdata : RÉINITIALISATION D'USINE"),
    (
        (TYPE_SESSION, 0x08),
        "Enable T-Flash : redirige le flash vers la carte SD",
    ),
    ((TYPE_SESSION, 0x09), "Change region code : modifie la CSC"),
    (
        (TYPE_PIT, 0x00),
        "Request PIT flash : réécriture de la table des partitions",
    ),
    ((TYPE_FILE, 0x00), "File transfer : flash de partition"),
    ((TYPE_FILE, 0x02), "File transfer sequence : flash de partition"),
    (
        (TYPE_FILE, 0x03),
        "End file transfer : écriture effective de la partition",
    ),
    ((TYPE_END, 0x01), "Reboot : change l'état de l'appareil"),
    ((TYPE_END, 0x02), "Reboot into Odin"),
    ((TYPE_END, 0x03), "Shutdown"),
];

/// Commandes texte pré-handshake connues (samsung-docs `Commands.md`).
/// Seuls `ODIN` et `DVIF` sont émis par frp-diag.
pub const FORBIDDEN_TEXT: &[(&str, &str)] = &[
    (
        "PROMPT",
        "accès à setenv/saveenv/reset du bootloader : modifie l'environnement",
    ),
    (
        "SECCMD",
        "0x01 force le bit de garantie Knox, 0x02 efface le jeton EMC : IRRÉVERSIBLE",
    ),
    ("RESET", "éteint l'appareil"),
    ("ROOTING", "effet inconnu"),
    ("ATQ0", "effet inconnu"),
];

/// Décode une réponse de contrôle de 8 octets : (type, valeur).
pub fn decode_response(buf: &[u8]) -> Option<(u32, u32)> {
    if buf.len() != RESPONSE_LEN {
        return None;
    }
    Some((
        u32::from_le_bytes(buf[0..4].try_into().ok()?),
        u32::from_le_bytes(buf[4..8].try_into().ok()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_requests() -> Vec<Request> {
        vec![
            Request::BeginSession {
                protocol_version: DEFAULT_PROTOCOL_VERSION,
            },
            Request::PitDumpRequest,
            Request::PitDumpBlock(0),
            Request::PitDumpEnd,
            Request::DevInfoRequest,
            Request::DevInfoBlock(0),
            Request::DevInfoEnd,
            Request::EndSession,
        ]
    }

    #[test]
    fn no_request_encodes_a_forbidden_command() {
        for r in all_requests() {
            let enc = r.encode();
            let t = u32::from_le_bytes(enc[0..4].try_into().unwrap());
            let c = u32::from_le_bytes(enc[4..8].try_into().unwrap());
            assert!(
                !FORBIDDEN.iter().any(|(tc, _)| *tc == (t, c)),
                "{} encode une commande interdite {t:#x}/{c:#x}",
                r.name()
            );
            assert_ne!(t, TYPE_FILE, "aucun paquet de transfert de fichier ne doit exister");
        }
    }

    #[test]
    fn encoding_matches_heimdall_layout() {
        // BeginSession Heimdall : 64 00 00 00 | 00 00 00 00 | 04 00 00 00 | 0…
        let e = Request::BeginSession { protocol_version: 4 }.encode();
        assert_eq!(&e[..12], &[0x64, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]);
        assert!(e[12..].iter().all(|&b| b == 0));
        assert_eq!(e.len(), 1024);

        let e = Request::PitDumpBlock(3).encode();
        assert_eq!(&e[..12], &[0x65, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]);

        let e = Request::EndSession.encode();
        assert_eq!(&e[..8], &[0x67, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn decode_response_roundtrip() {
        assert_eq!(decode_response(&[0x65, 0, 0, 0, 0, 0x40, 0, 0]), Some((0x65, 0x4000)));
        assert_eq!(decode_response(&[0; 7]), None);
    }
}
