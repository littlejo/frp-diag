//! Rapport de diagnostic : assemblage des observations, constats qualifiés
//! (vérifié / observé / hypothèse) et rendu JSON + Markdown.

pub mod firmware;
mod markdown;

use frp_detect::{Detection, DeviceMode, UsbDeviceSnapshot};
use frp_odin::ProbeResult;
use frp_pit::Pit;
use serde::Serialize;

pub use markdown::render_markdown;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    /// Lu directement sur l'appareil par un protocole vérifié.
    Observed,
    /// Déduit d'une donnée observée selon une convention communautaire.
    Inferred,
    /// Hypothèse à confirmer.
    Hypothesis,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub certainty: Certainty,
    pub topic: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OdinSection {
    pub device: UsbDeviceSnapshot,
    pub probe: ProbeResult,
    pub pit: Option<Pit>,
    pub pit_error: Option<String>,
    /// Chemin du fichier PIT brut sauvegardé, le cas échéant.
    pub pit_file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub generated_at: String,
    pub read_only: bool,
    /// Commandes effectivement envoyées à l'appareil, dans l'ordre.
    pub commands_sent: Vec<String>,
    pub devices: Vec<Detection>,
    pub odin: Option<OdinSection>,
    pub findings: Vec<Finding>,
    pub redacted: bool,
}

impl Report {
    pub fn new(devices: Vec<Detection>, odin: Option<OdinSection>) -> Self {
        let commands_sent = odin
            .as_ref()
            .map(|o| o.probe.steps.iter().map(|s| s.step.to_string()).collect())
            .unwrap_or_default();
        let mut r = Self {
            tool: format!("frp-diag {}", env!("CARGO_PKG_VERSION")),
            generated_at: utc_now(),
            read_only: true,
            commands_sent,
            devices,
            odin,
            findings: Vec::new(),
            redacted: false,
        };
        r.findings = findings(&r);
        r
    }

    /// Masque les identifiants uniques (n° de série, DID, UN, RAND).
    pub fn redact(&mut self) {
        fn mask(s: &mut String) {
            let keep = s.chars().take(2).collect::<String>();
            *s = format!("{keep}…(masqué)");
        }
        for d in &mut self.devices {
            if let Some(s) = d.device.serial.as_mut() {
                mask(s);
            }
        }
        if let Some(o) = self.odin.as_mut() {
            if let Some(s) = o.device.serial.as_mut() {
                mask(s);
            }
            if let Some(dv) = o.probe.dvif.as_mut() {
                for k in ["DID", "UN", "RAND"] {
                    if let Some(v) = dv.fields.get_mut(k) {
                        mask(v);
                    }
                }
                dv.raw = "(masqué)".into();
            }
            if let Some(di) = o.probe.devinfo.as_mut() {
                for it in di.items.iter_mut().filter(|i| i.kind_name == "serial") {
                    mask(&mut it.value);
                }
            }
        }
        self.redacted = true;
    }
}

fn findings(r: &Report) -> Vec<Finding> {
    let mut f = Vec::new();
    let mut add = |certainty, topic, text: String| f.push(Finding { certainty, topic, text });

    if r.devices.is_empty() {
        add(
            Certainty::Observed,
            "usb",
            "Aucun appareil Samsung/ADB/fastboot/MTP visible. Vérifier le câble (données, pas charge seule), \
             le passthrough USB si la machine est virtuelle, et `frp-diag list --all`."
                .into(),
        );
    }
    for d in &r.devices {
        let id = d.device.usb_id();
        let text = match d.mode {
            DeviceMode::OdinDownload => format!("{id} : mode Download probable (confiance {:?}).", d.confidence),
            DeviceMode::Mtp => format!(
                "{id} : Android démarré, MTP seul. ADB inactif : cohérent avec un appareil en assistant de configuration (FRP)."
            ),
            DeviceMode::Adb => format!("{id} : ADB actif."),
            DeviceMode::Fastboot => format!("{id} : fastboot/fastbootd."),
            DeviceMode::SamsungUnknown => format!("{id} : appareil Samsung, mode non reconnu (charge seule ?)."),
            DeviceMode::NotRelevant => continue,
        };
        add(Certainty::Observed, "usb", text);
    }

    let Some(o) = &r.odin else { return f };
    if o.probe.handshake_ok {
        add(
            Certainty::Observed,
            "odin",
            "Handshake ODIN/LOKE réussi : mode Download confirmé.".into(),
        );
    }
    if let Some(s) = &o.probe.session {
        add(
            Certainty::Observed,
            "odin",
            format!(
                "Protocole Odin négocié v{} (réponse brute 0x{:08x}). Si la valeur égale la version annoncée, \
                 le bootloader supporte au moins cette version.",
                s.protocol_version, s.raw
            ),
        );
    }

    if let Some(dv) = &o.probe.dvif {
        for (k, label) in [
            ("MODEL", "Modèle"),
            ("SALES", "Code région (CSC)"),
            ("VER", "Version de build"),
            ("FWVER", "FWVER"),
        ] {
            if let Some(v) = dv.fields.get(k) {
                add(Certainty::Observed, "dvif", format!("{label} (DVIF {k}) : {v}"));
            }
        }
        if let Some(fw) = dv.fields.get("VER").and_then(|v| firmware::parse(v)) {
            add(Certainty::Inferred, "firmware", describe_fw(&fw));
        }
    }

    if let Some(pit) = &o.pit {
        add(
            Certainty::Observed,
            "pit",
            format!(
                "PIT lue : {} partitions, projet « {} ».",
                pit.entry_count, pit.project_name
            ),
        );
        if let Some(s) = &pit.signer {
            add(
                Certainty::Observed,
                "pit",
                format!(
                    "Bloc signataire PIT : modèle « {} », version « {} ».",
                    s.model_name, s.version_name
                ),
            );
            if let Some(fw) = firmware::parse(&s.version_name) {
                add(Certainty::Inferred, "firmware", describe_fw(&fw));
            }
            if !s.kill_switch_magic.is_empty() {
                add(
                    Certainty::Inferred,
                    "frp",
                    format!(
                        "Champ KillSwitchMagic de la PIT = « {} » : type de verrou prévu par le build \
                         (frp = Factory Reset Protection, ral = Reactivation Lock), PAS l'état actuel.",
                        s.kill_switch_magic
                    ),
                );
            }
        }
        let frp_like: Vec<&str> = pit
            .entries
            .iter()
            .map(|e| e.partition_name.as_str())
            .filter(|n| {
                let n = n.to_ascii_lowercase();
                n == "persistent" || n == "frp" || n == "steady" || n == "persist"
            })
            .collect();
        if frp_like.is_empty() {
            add(
                Certainty::Hypothesis,
                "frp",
                "Aucune partition nommée persistent/frp dans la PIT.".into(),
            );
        } else {
            add(
                Certainty::Hypothesis,
                "frp",
                format!(
                    "Partition(s) {} présente(s) : emplacement probable du bloc FRP (AOSP `ro.frp.pst`). \
                     Non vérifiable en lecture via Odin.",
                    frp_like.join(", ")
                ),
            );
        }
    } else if let Some(e) = &o.pit_error {
        add(Certainty::Observed, "pit", format!("PIT non exploitable : {e}"));
    }

    add(
        Certainty::Observed,
        "limites",
        "Les états FRP LOCK, OEM LOCK, KG STATE et WARRANTY VOID ne sont exposés par aucune commande Odin \
         documentée : les relever sur l'écran du mode Download (photo de l'écran)."
            .into(),
    );
    f
}

fn describe_fw(fw: &firmware::FirmwareVersion) -> String {
    format!(
        "Firmware {} : modèle {}, révision bootloader {} (anti-rollback), lettre OS « {} », {}.",
        fw.raw,
        fw.model,
        fw.bootloader_revision,
        fw.os_letter,
        match (fw.year, fw.month) {
            (Some(y), Some(m)) => format!("build {m:02}/{y}"),
            _ => "date non décodée".into(),
        }
    )
}

/// Horodatage UTC ISO 8601 sans dépendance externe.
pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc(secs)
}

pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Algorithme « days from civil » inversé (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use frp_detect::{InterfaceSnapshot, classify};

    fn download_device() -> UsbDeviceSnapshot {
        UsbDeviceSnapshot {
            bus: "1".into(),
            address: 5,
            vendor_id: 0x04e8,
            product_id: 0x685d,
            device_version: 0x100,
            manufacturer: Some("SAMSUNG".into()),
            product: None,
            serial: Some("R5CT123456".into()),
            interfaces: vec![
                InterfaceSnapshot {
                    number: 0,
                    class: 2,
                    subclass: 2,
                    protocol: 1,
                    name: None,
                },
                InterfaceSnapshot {
                    number: 1,
                    class: 10,
                    subclass: 0,
                    protocol: 0,
                    name: None,
                },
            ],
        }
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_796_299_200), "2026-12-03T12:00:00Z");
    }

    #[test]
    fn empty_report_advises_on_usb() {
        let r = Report::new(vec![], None);
        assert!(r.findings[0].text.contains("Aucun appareil"));
        assert!(r.read_only);
    }

    #[test]
    fn report_with_pit_flags_persistent_partition() {
        let dev = download_device();
        let pit_raw = frp_pit::testutil::sample();
        let pit = frp_pit::parse(&pit_raw).unwrap();
        let probe = ProbeResult {
            handshake_ok: true,
            ..Default::default()
        };
        let odin = OdinSection {
            device: dev.clone(),
            probe,
            pit: Some(pit),
            pit_error: None,
            pit_file: None,
        };
        let r = Report::new(vec![classify(&dev)], Some(odin));
        assert!(
            r.findings
                .iter()
                .any(|f| f.topic == "frp" && f.text.contains("PERSISTENT"))
        );
        assert!(r.findings.iter().any(|f| f.text.contains("PAS l'état actuel")));
        assert!(r.findings.iter().any(|f| f.topic == "limites"));
        let md = render_markdown(&r);
        assert!(md.contains("| PERSISTENT |"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"read_only\":true"));
    }

    #[test]
    fn redaction_masks_serials() {
        let dev = download_device();
        let mut r = Report::new(vec![classify(&dev)], None);
        r.redact();
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("R5CT123456"));
        assert!(r.redacted);
    }
}
