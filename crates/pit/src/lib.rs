//! Parseur de PIT (Partition Information Table) Samsung.
//!
//! Format recoupé entre :
//! - Heimdall `libpit/source/libpit.{h,cpp}` (en-tête 28 octets, entrées 132 octets) ;
//! - samsung-docs `docs/PIT.md` (sémantique des champs, bloc de signature) ;
//! - Thor `PIT/PitData.cs`.
//!
//! Tous les entiers sont en little-endian.

use serde::Serialize;

pub const PIT_MAGIC: u32 = 0x1234_9876;
pub const HEADER_LEN: usize = 28;
pub const ENTRY_LEN: usize = 132;
pub const SIGNER_INFO_LEN: usize = 256;
/// Garde-fou contre un compteur d'entrées aberrant.
pub const MAX_ENTRIES: u32 = 512;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PitError {
    #[error("PIT trop court ({0} octets)")]
    TooShort(usize),
    #[error("magic invalide 0x{0:08x} (attendu 0x12349876)")]
    BadMagic(u32),
    #[error("nombre d'entrées aberrant : {0}")]
    BadCount(u32),
    #[error("PIT tronqué : {count} entrées nécessitent {needed} octets, {have} disponibles")]
    Truncated { count: u32, needed: usize, have: usize },
}

#[derive(Debug, Clone, Serialize)]
pub struct Pit {
    pub entry_count: u32,
    /// Champ « GANG name » (souvent `COM_TAR2`).
    pub gang_name: String,
    /// Nom de projet / identifiant CPU-BL (ex. `s5e8825`).
    pub project_name: String,
    /// Octets 24..28 : « reserved » (samsung-docs) ou `luCount` u16 (Heimdall).
    pub reserved: u32,
    pub entries: Vec<PitEntry>,
    pub signer: Option<SignerInfo>,
    pub total_len: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PitEntry {
    /// 0 = AP/Phone, 1 = CP/Modem.
    pub binary_type: u32,
    pub device_type: u32,
    pub identifier: u32,
    /// v1 : attributs ; v2 : type de partition.
    pub attributes: u32,
    /// v1 : attributs de mise à jour ; v2 : système de fichiers.
    pub update_attributes: u32,
    /// v1 : taille de bloc ; v2 : bloc de début.
    pub block_size_or_offset: u32,
    pub block_count: u32,
    pub file_offset: u32,
    pub file_size: u32,
    pub partition_name: String,
    pub flash_filename: String,
    pub fota_filename: String,
}

impl PitEntry {
    pub fn binary_type_name(&self) -> &'static str {
        match self.binary_type {
            0 => "AP",
            1 => "CP",
            _ => "?",
        }
    }

    pub fn device_type_name(&self) -> &'static str {
        // Table v2 de samsung-docs (0‑5). 8 observé sur Galaxy A33 (stockage UFS) : non documenté.
        match self.device_type {
            0 => "OneNAND",
            1 => "NAND",
            2 => "eMMC",
            3 => "SPI",
            4 => "IDE",
            5 => "NAND x16",
            8 => "UFS?",
            _ => "?",
        }
    }
}

/// Bloc « signer info » décrit par samsung-docs (motif ImHex), présent après
/// les entrées sur les PIT signés. Les champs sont des chaînes ASCII.
///
/// ATTENTION : `kill_switch_magic` (« frp » / « ral ») indique le *type* de
/// verrou prévu par ce build, pas l'état actuel du verrou sur l'appareil.
#[derive(Debug, Clone, Serialize)]
pub struct SignerInfo {
    pub sign_system_revision: String,
    pub quick_build_id: String,
    pub version_name: String,
    pub build_time: String,
    pub model_name: String,
    pub system_rp_value: String,
    pub kernel_rp_value: String,
    pub build_variant: String,
    pub kill_switch_magic: String,
    pub factory_build: String,
    pub binary_name: String,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("slice de 4 octets"))
}

/// Chaîne C de longueur fixe : coupée au premier NUL, caractères non
/// imprimables remplacés.
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b[..end]
        .iter()
        .map(|&c| {
            if c.is_ascii_graphic() || c == b' ' {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

pub fn parse(data: &[u8]) -> Result<Pit, PitError> {
    if data.len() < HEADER_LEN {
        return Err(PitError::TooShort(data.len()));
    }
    let magic = u32_at(data, 0);
    if magic != PIT_MAGIC {
        return Err(PitError::BadMagic(magic));
    }
    let count = u32_at(data, 4);
    if count > MAX_ENTRIES {
        return Err(PitError::BadCount(count));
    }
    let entries_end = HEADER_LEN + count as usize * ENTRY_LEN;
    if data.len() < entries_end {
        return Err(PitError::Truncated {
            count,
            needed: entries_end,
            have: data.len(),
        });
    }

    let entries = (0..count as usize)
        .map(|i| {
            let e = &data[HEADER_LEN + i * ENTRY_LEN..HEADER_LEN + (i + 1) * ENTRY_LEN];
            PitEntry {
                binary_type: u32_at(e, 0),
                device_type: u32_at(e, 4),
                identifier: u32_at(e, 8),
                attributes: u32_at(e, 12),
                update_attributes: u32_at(e, 16),
                block_size_or_offset: u32_at(e, 20),
                block_count: u32_at(e, 24),
                file_offset: u32_at(e, 28),
                file_size: u32_at(e, 32),
                partition_name: cstr(&e[36..68]),
                flash_filename: cstr(&e[68..100]),
                fota_filename: cstr(&e[100..132]),
            }
        })
        .collect();

    Ok(Pit {
        entry_count: count,
        gang_name: cstr(&data[8..16]),
        project_name: cstr(&data[16..24]),
        reserved: u32_at(data, 24),
        entries,
        signer: parse_signer(&data[entries_end..]),
        total_len: data.len(),
    })
}

fn parse_signer(rest: &[u8]) -> Option<SignerInfo> {
    if rest.len() < SIGNER_INFO_LEN || rest[..SIGNER_INFO_LEN].iter().all(|&b| b == 0) {
        return None;
    }
    let s = &rest[..SIGNER_INFO_LEN];
    let info = SignerInfo {
        sign_system_revision: cstr(&s[0..16]),
        quick_build_id: cstr(&s[16..32]),
        version_name: cstr(&s[32..64]),
        build_time: cstr(&s[64..80]),
        model_name: cstr(&s[80..112]),
        system_rp_value: cstr(&s[112..128]),
        kernel_rp_value: cstr(&s[128..144]),
        build_variant: cstr(&s[144..148]),
        kill_switch_magic: cstr(&s[148..152]),
        factory_build: cstr(&s[152..156]),
        binary_name: cstr(&s[156..172]),
    };
    // Heuristique : un bloc de signature plausible contient au moins un nom
    // de modèle ou de version imprimable.
    (!info.model_name.is_empty() || !info.version_name.is_empty()).then_some(info)
}

/// Construction de PIT synthétiques pour les tests (ici et dans les autres crates).
pub mod testutil {
    use super::*;

    pub struct EntrySpec<'a> {
        pub binary_type: u32,
        pub device_type: u32,
        pub id: u32,
        pub start: u32,
        pub count: u32,
        pub name: &'a str,
        pub file: &'a str,
    }

    fn put_str(buf: &mut [u8], s: &str) {
        let b = s.as_bytes();
        buf[..b.len()].copy_from_slice(b);
    }

    pub fn build(project: &str, entries: &[EntrySpec<'_>], signer_model: Option<&str>) -> Vec<u8> {
        let mut v = vec![0u8; HEADER_LEN + entries.len() * ENTRY_LEN];
        v[0..4].copy_from_slice(&PIT_MAGIC.to_le_bytes());
        v[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        put_str(&mut v[8..16], "COM_TAR2");
        put_str(&mut v[16..24], project);
        for (i, e) in entries.iter().enumerate() {
            let o = HEADER_LEN + i * ENTRY_LEN;
            for (k, val) in [e.binary_type, e.device_type, e.id, 0, 0, e.start, e.count, 0, 0]
                .iter()
                .enumerate()
            {
                v[o + k * 4..o + k * 4 + 4].copy_from_slice(&val.to_le_bytes());
            }
            put_str(&mut v[o + 36..o + 68], e.name);
            put_str(&mut v[o + 68..o + 100], e.file);
        }
        if let Some(model) = signer_model {
            let mut s = vec![0u8; SIGNER_INFO_LEN + 256];
            put_str(&mut s[32..64], "TEST-VERSION");
            put_str(&mut s[80..112], model);
            put_str(&mut s[144..148], "usr");
            put_str(&mut s[148..152], "frp");
            v.extend_from_slice(&s);
        }
        // Les PIT transférés sont paddés à 4096 (libpit kPaddedSizeMultiplicand).
        v.resize(v.len().div_ceil(4096) * 4096, 0);
        v
    }

    pub fn sample() -> Vec<u8> {
        build(
            "s5e8825",
            &[
                EntrySpec {
                    binary_type: 0,
                    device_type: 2,
                    id: 1,
                    start: 0,
                    count: 8192,
                    name: "BOOTLOADER",
                    file: "sboot.bin",
                },
                EntrySpec {
                    binary_type: 0,
                    device_type: 2,
                    id: 20,
                    start: 8192,
                    count: 2048,
                    name: "PERSISTENT",
                    file: "",
                },
                EntrySpec {
                    binary_type: 1,
                    device_type: 2,
                    id: 30,
                    start: 10240,
                    count: 4096,
                    name: "RADIO",
                    file: "modem.bin",
                },
            ],
            Some("SM-TEST"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample() {
        let pit = parse(&testutil::sample()).unwrap();
        assert_eq!(pit.entry_count, 3);
        assert_eq!(pit.gang_name, "COM_TAR2");
        assert_eq!(pit.project_name, "s5e8825");
        assert_eq!(pit.entries[1].partition_name, "PERSISTENT");
        assert_eq!(pit.entries[2].binary_type_name(), "CP");
        assert_eq!(pit.entries[0].flash_filename, "sboot.bin");
        assert_eq!(pit.total_len, 4096);
        let s = pit.signer.unwrap();
        assert_eq!(s.model_name, "SM-TEST");
        assert_eq!(s.kill_switch_magic, "frp");
    }

    #[test]
    fn no_signer_when_padding_only() {
        let data = testutil::build("x", &[], None);
        assert!(parse(&data).unwrap().signer.is_none());
    }

    #[test]
    fn rejects_bad_magic() {
        let mut d = testutil::sample();
        d[0] = 0;
        assert!(matches!(parse(&d), Err(PitError::BadMagic(_))));
    }

    #[test]
    fn rejects_truncated() {
        let d = testutil::sample();
        assert!(matches!(parse(&d[..HEADER_LEN + 10]), Err(PitError::Truncated { .. })));
    }

    #[test]
    fn rejects_absurd_count() {
        let mut d = testutil::sample();
        d[4..8].copy_from_slice(&100_000u32.to_le_bytes());
        assert_eq!(parse(&d).unwrap_err(), PitError::BadCount(100_000));
    }

    #[test]
    fn rejects_short_input() {
        assert_eq!(parse(&[0; 4]).unwrap_err(), PitError::TooShort(4));
    }
}

#[cfg(test)]
mod real_capture {
    use super::*;

    /// PIT lue sur un Galaxy A33 SM-A336B réel (frp-diag probe, 2026-12-03).
    #[test]
    fn real_a33_pit() {
        let pit = parse(include_bytes!("../../../fixtures/pit/real-a33-sm-a336b.pit")).unwrap();
        assert_eq!(pit.total_len, 8192);
        assert_eq!(pit.entry_count, 48);
        assert_eq!(pit.gang_name, "COM_TAR2");
        assert_eq!(pit.project_name, "S5E9925");
        let persistent = pit.entries.iter().find(|e| e.partition_name == "PERSISTENT").unwrap();
        assert_eq!((persistent.identifier, persistent.block_count), (20, 128));
        assert!(pit.entries.iter().any(|e| e.partition_name == "STEADY"));
        assert!(pit.entries.iter().all(|e| e.device_type == 8));
        let s = pit.signer.unwrap();
        assert_eq!(s.model_name, "SM-A336B_EUR_XX_EKEY0");
        assert_eq!(s.version_name, "A336BXXU4CWB2");
        assert_eq!(s.kill_switch_magic, "frp");
        assert_eq!(s.binary_name, "pit");
    }
}
