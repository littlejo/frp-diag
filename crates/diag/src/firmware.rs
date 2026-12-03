//! Décodage d'une version de firmware Samsung, ex. `A336BXXUDGYI3`.
//!
//! Convention communautaire (non documentée par Samsung) :
//! `<modèle><région:2><type:1><révision BL:1><OS majeur:1><année:1><mois:1><build:1+>`.
//! Le décodage se fait depuis la fin, la longueur du modèle étant variable.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirmwareVersion {
    pub raw: String,
    pub model: String,
    pub region: String,
    /// `U` = build utilisateur, `S` = build sécurité (convention).
    pub build_type: char,
    /// Révision anti-rollback du bootloader (« binary bit ») : 1‑9 puis A=10…
    pub bootloader_revision: u32,
    /// Lettre de branche logicielle. Ne correspond PAS à la version d'Android :
    /// un A33 en `A336BXXU4CWB2` (lettre C) est sous Android 12 (empreinte recovery).
    pub os_letter: char,
    pub year: Option<u32>,
    pub month: Option<u32>,
    pub build: String,
}

fn year_from_letter(c: char) -> Option<u32> {
    // R=2018 … Z=2026 (convention observée sur les firmwares publics).
    let c = c.to_ascii_uppercase();
    ('R'..='Z').contains(&c).then(|| 2018 + (c as u32 - 'R' as u32))
}

fn month_from_letter(c: char) -> Option<u32> {
    let c = c.to_ascii_uppercase();
    ('A'..='L').contains(&c).then(|| 1 + (c as u32 - 'A' as u32))
}

fn revision(c: char) -> Option<u32> {
    c.to_digit(36)
}

pub fn parse(raw: &str) -> Option<FirmwareVersion> {
    let s = raw.trim();
    if !s.is_ascii() || s.len() < 12 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let b: Vec<char> = s.chars().collect();
    let n = b.len();
    // build = dernier caractère (parfois plus long : on reste sur 1, cas majoritaire)
    let build = b[n - 1].to_string();
    let month = b[n - 2];
    let year = b[n - 3];
    let os_letter = b[n - 4];
    let bl = b[n - 5];
    let build_type = b[n - 6];
    let region: String = b[n - 8..n - 6].iter().collect();
    let model: String = b[..n - 8].iter().collect();
    if model.len() < 4 {
        return None;
    }
    Some(FirmwareVersion {
        raw: s.to_string(),
        model,
        region,
        build_type,
        bootloader_revision: revision(bl)?,
        os_letter,
        year: year_from_letter(year),
        month: month_from_letter(month),
        build,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a33_one_ui_8_beta() {
        // Version citée par SamMobile (juillet 2025).
        let f = parse("A336BXXUDGYG1").unwrap();
        assert_eq!(f.model, "A336B");
        assert_eq!(f.region, "XX");
        assert_eq!(f.build_type, 'U');
        assert_eq!(f.bootloader_revision, 13);
        assert_eq!(f.os_letter, 'G');
        assert_eq!(f.year, Some(2025));
        assert_eq!(f.month, Some(7));
        assert_eq!(f.build, "1");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("").is_none());
        assert!(parse("A336B-XX").is_none());
        assert!(parse("short").is_none());
    }
}
