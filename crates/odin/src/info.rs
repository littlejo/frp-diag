//! Parseurs des réponses d'information : DVIF (texte) et devinfo 0x69 (binaire).
//! Les deux formats ne sont documentés que par samsung-docs : ils sont
//! parsés de façon tolérante et la donnée brute est toujours conservée.

use std::collections::BTreeMap;

use serde::Serialize;

/// Réponse `DVIF`.
///
/// Format samsung-docs : `@#MODEL=…;VENDOR=…;FWVER=…;SALES=…;VER=…;DID=…;RAND=…;TMU_TEMP=…@#`
/// suivi éventuellement de `@#UN=…;CAPA=…;PRODUCT=…@#`.
///
/// Observé sur SM-A336B (bootloader A336BXXU4CWB2) : un seul segment, champs mêlés, `;` final,
/// pas de `RAND`, champs supplémentaires `PROV` et `NAD_TEMP`, et `VENDOR` = fabricant du
/// stockage (`SKhynix`), pas du SoC :
/// `@#MODEL=…;UN=…;CAPA=128;VENDOR=SKhynix;FWVER=0001;PRODUCT=…;PROV=PASS;SALES=EUX;VER=…;DID=…;TMU_TEMP=32;NAD_TEMP=40;@#`
#[derive(Debug, Clone, Serialize)]
pub struct Dvif {
    pub fields: BTreeMap<String, String>,
    pub raw: String,
}

pub fn parse_dvif(raw: &str) -> Dvif {
    let mut fields = BTreeMap::new();
    for segment in raw.split("@#") {
        for pair in segment.split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                let k = k.trim();
                if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    fields.insert(k.to_string(), v.trim_end_matches('\0').trim().to_string());
                }
            }
        }
    }
    Dvif {
        fields,
        raw: raw.to_string(),
    }
}

pub const DEVINFO_MAGIC: u32 = 0x1234_5678;

#[derive(Debug, Clone, Serialize)]
pub struct DevInfoItem {
    pub kind: u32,
    pub kind_name: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DevInfo {
    pub items: Vec<DevInfoItem>,
    /// Avertissements de parsing (format non vérifié sur appareil réel).
    pub warnings: Vec<String>,
}

fn kind_name(k: u32) -> &'static str {
    match k {
        0 => "model_name",
        1 => "serial",
        2 => "omc_sales_code",
        3 => "carrier_id",
        _ => "unknown",
    }
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Format samsung-docs `Device Information.md` :
/// magic 0x12345678, count, puis `count` × (type, offset, size), puis les
/// données. L'offset peut pointer soit sur un en-tête (type, size) suivi des
/// données, soit directement sur les données : les deux sont essayés.
pub fn parse_devinfo(b: &[u8]) -> Result<DevInfo, String> {
    let magic = u32_at(b, 0).ok_or("devinfo trop court")?;
    if magic != DEVINFO_MAGIC {
        return Err(format!("magic devinfo 0x{magic:08x} (attendu 0x12345678)"));
    }
    let count = u32_at(b, 4).ok_or("devinfo tronqué")?;
    if count > 64 {
        return Err(format!("nombre d'éléments aberrant : {count}"));
    }
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for i in 0..count as usize {
        let base = 8 + i * 12;
        let (Some(kind), Some(off), Some(size)) = (u32_at(b, base), u32_at(b, base + 4), u32_at(b, base + 8)) else {
            warnings.push(format!("entrée {i} : table des emplacements tronquée"));
            break;
        };
        let (off, size) = (off as usize, size as usize);
        let value = match (u32_at(b, off), u32_at(b, off + 4)) {
            (Some(k2), Some(s2)) if k2 == kind && (s2 as usize) <= size => b.get(off + 8..off + 8 + s2 as usize),
            _ => b.get(off..off + size),
        };
        match value {
            Some(v) => items.push(DevInfoItem {
                kind,
                kind_name: kind_name(kind),
                value: text(v),
            }),
            None => warnings.push(format!(
                "entrée {i} : données hors limites (offset {off}, taille {size})"
            )),
        }
    }
    Ok(DevInfo { items, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dvif_documented_format() {
        let d = parse_dvif(
            "@#MODEL=SM-A336B;VENDOR=SAMSUNG;FWVER=1;SALES=XEF;VER=A336BXXUDGYI3;DID=0123;RAND=YWJj;TMU_TEMP=31@#\
             @#UN=0123ABCD;CAPA=128;PRODUCT=KM8V8001JM@#",
        );
        assert_eq!(d.fields["MODEL"], "SM-A336B");
        assert_eq!(d.fields["SALES"], "XEF");
        assert_eq!(d.fields["VER"], "A336BXXUDGYI3");
        assert_eq!(d.fields["CAPA"], "128");
        assert_eq!(d.fields.len(), 11);
    }

    #[test]
    fn dvif_real_a33_format() {
        // Réponse réelle d'un SM-A336B, identifiants UN et DID masqués.
        let d = parse_dvif(
            "@#MODEL=SM-A336B;UN=REDACTEDREDACTED0000;CAPA=128;VENDOR=SKhynix;FWVER=0001;\
             PRODUCT=H9HQ15AECMBDAR;PROV=PASS;SALES=EUX;VER=A336BXXU4CWB2;DID=REDACTED;\
             TMU_TEMP=32;NAD_TEMP=40;@#",
        );
        assert_eq!(d.fields.len(), 12);
        assert_eq!(d.fields["MODEL"], "SM-A336B");
        assert_eq!(d.fields["VENDOR"], "SKhynix");
        assert_eq!(d.fields["CAPA"], "128");
        assert_eq!(d.fields["PROV"], "PASS");
        assert_eq!(d.fields["NAD_TEMP"], "40");
        assert!(!d.fields.contains_key("RAND"));
    }

    #[test]
    fn dvif_garbage_is_tolerated() {
        let d = parse_dvif("\0\0nonsense");
        assert!(d.fields.is_empty());
        assert_eq!(d.raw, "\0\0nonsense");
    }

    fn devinfo_sample(with_headers: bool) -> Vec<u8> {
        let vals: [(u32, &[u8]); 2] = [(0, b"SM-A336B"), (2, b"XEF")];
        let table_end = 8 + vals.len() * 12;
        let mut data = Vec::new();
        let mut table = Vec::new();
        for (k, v) in vals {
            let off = table_end + data.len();
            if with_headers {
                data.extend_from_slice(&k.to_le_bytes());
                data.extend_from_slice(&(v.len() as u32).to_le_bytes());
            }
            data.extend_from_slice(v);
            let size = if with_headers { v.len() + 8 } else { v.len() };
            table.extend_from_slice(&k.to_le_bytes());
            table.extend_from_slice(&(off as u32).to_le_bytes());
            table.extend_from_slice(&(size as u32).to_le_bytes());
        }
        let mut b = DEVINFO_MAGIC.to_le_bytes().to_vec();
        b.extend_from_slice(&(vals.len() as u32).to_le_bytes());
        b.extend(table);
        b.extend(data);
        b
    }

    #[test]
    fn devinfo_with_item_headers() {
        let d = parse_devinfo(&devinfo_sample(true)).unwrap();
        assert_eq!(d.items[0].value, "SM-A336B");
        assert_eq!(d.items[1].kind_name, "omc_sales_code");
        assert_eq!(d.items[1].value, "XEF");
    }

    #[test]
    fn devinfo_raw_offsets() {
        let d = parse_devinfo(&devinfo_sample(false)).unwrap();
        assert_eq!(d.items[0].value, "SM-A336B");
    }

    #[test]
    fn devinfo_bad_magic() {
        assert!(parse_devinfo(&[0; 16]).is_err());
    }
}
