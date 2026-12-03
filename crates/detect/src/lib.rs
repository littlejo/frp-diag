//! Détection et classification du mode USB d'un appareil Samsung.
//!
//! La classification ne fait **aucune** communication avec l'appareil : elle
//! repose uniquement sur les descripteurs USB déjà lus par le noyau (sysfs sous
//! Linux). Elle est donc sans effet sur le téléphone. Le mode Download n'est
//! confirmé qu'ensuite, par le handshake Odin (`frp-odin`).

use serde::{Deserialize, Serialize};

pub const VID_SAMSUNG: u16 = 0x04e8;
pub const VID_GOOGLE: u16 = 0x18d1;

/// PIDs Samsung en mode Download connus de Heimdall
/// (`BridgeManager.h` : kPidGalaxyS, kPidGalaxyS2, kPidDroidCharge).
pub const DOWNLOAD_PIDS: &[u16] = &[0x685d, 0x6601, 0x68c3];

/// Photographie des descripteurs d'un appareil, indépendante de nusb pour
/// pouvoir être sérialisée en fixture et rejouée dans les tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceSnapshot {
    pub bus: String,
    pub address: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub device_version: u16,
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    pub interfaces: Vec<InterfaceSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceSnapshot {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    #[serde(default)]
    pub name: Option<String>,
}

impl UsbDeviceSnapshot {
    pub fn from_nusb(info: &nusb::DeviceInfo) -> Self {
        Self {
            bus: info.bus_id().to_string(),
            address: info.device_address(),
            vendor_id: info.vendor_id(),
            product_id: info.product_id(),
            device_version: info.device_version(),
            manufacturer: info.manufacturer_string().map(str::to_owned),
            product: info.product_string().map(str::to_owned),
            serial: info.serial_number().map(str::to_owned),
            interfaces: info
                .interfaces()
                .map(|i| InterfaceSnapshot {
                    number: i.interface_number(),
                    class: i.class(),
                    subclass: i.subclass(),
                    protocol: i.protocol(),
                    name: i.interface_string().map(str::to_owned),
                })
                .collect(),
        }
    }

    pub fn usb_id(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor_id, self.product_id)
    }
}

/// Fonction d'une interface, déduite de (classe, sous-classe, protocole).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    /// ff/42/01 — interface ADB (AOSP `adb/daemon/usb.cpp`).
    Adb,
    /// ff/42/03 — fastboot (AOSP `fastboot/device/usb.cpp`, aussi fastbootd).
    Fastboot,
    /// 06/01/01 (Still Image / PTP) ou interface nommée « MTP ».
    Mtp,
    /// 02/02/xx — CDC ACM (port série ; modem AT en mode normal,
    /// interface de contrôle du canal Odin en mode Download).
    CdcAcm,
    /// 0a/xx/xx — CDC Data (canal bulk ; porte le protocole Odin en Download).
    CdcData,
    /// e0/01/03 ou 02/06 ou ef/04 — partage de connexion (RNDIS/ECM).
    Network,
    Other,
}

pub fn classify_interface(i: &InterfaceSnapshot) -> InterfaceKind {
    let name_is_mtp = i.name.as_deref().is_some_and(|n| n.trim().eq_ignore_ascii_case("mtp"));
    match (i.class, i.subclass, i.protocol) {
        (0xff, 0x42, 0x01) => InterfaceKind::Adb,
        (0xff, 0x42, 0x03) => InterfaceKind::Fastboot,
        (0x06, 0x01, 0x01) => InterfaceKind::Mtp,
        _ if name_is_mtp => InterfaceKind::Mtp,
        (0x02, 0x02, _) => InterfaceKind::CdcAcm,
        (0x0a, _, _) => InterfaceKind::CdcData,
        (0xe0, 0x01, 0x03) | (0x02, 0x06, _) | (0xef, 0x04, _) => InterfaceKind::Network,
        _ => InterfaceKind::Other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceMode {
    /// Mode Download Samsung (protocole Odin). À confirmer par handshake.
    OdinDownload,
    Fastboot,
    /// Android démarré (système ou recovery) avec ADB actif.
    Adb,
    /// Android démarré, MTP exposé, ADB inactif.
    Mtp,
    /// Samsung, aucune interface reconnue (ex. « charge seule »).
    SamsungUnknown,
    NotRelevant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub device: UsbDeviceSnapshot,
    pub mode: DeviceMode,
    pub confidence: Confidence,
    pub interfaces: Vec<(u8, InterfaceKind)>,
    /// Raisons lisibles ayant conduit à la conclusion.
    pub rationale: Vec<String>,
}

impl Detection {
    pub fn has(&self, kind: InterfaceKind) -> bool {
        self.interfaces.iter().any(|(_, k)| *k == kind)
    }
}

pub fn classify(device: &UsbDeviceSnapshot) -> Detection {
    let interfaces: Vec<(u8, InterfaceKind)> = device
        .interfaces
        .iter()
        .map(|i| (i.number, classify_interface(i)))
        .collect();
    let has = |k: InterfaceKind| interfaces.iter().any(|(_, x)| *x == k);
    let samsung = device.vendor_id == VID_SAMSUNG;
    let mut why = Vec::new();

    let (mode, confidence) = if samsung && DOWNLOAD_PIDS.contains(&device.product_id) && has(InterfaceKind::CdcData) {
        why.push(format!(
            "VID:PID {} figure dans la liste Download de Heimdall et une interface CDC Data (bulk) est présente",
            device.usb_id()
        ));
        why.push("à confirmer par le handshake Odin (ODIN → LOKE)".into());
        (DeviceMode::OdinDownload, Confidence::Medium)
    } else if has(InterfaceKind::Fastboot) {
        why.push("interface ff/42/03 (fastboot) présente".into());
        if !samsung {
            why.push(format!(
                "VID 0x{:04x} : fastbootd s'annonce parfois avec le VID Google",
                device.vendor_id
            ));
        }
        (DeviceMode::Fastboot, Confidence::High)
    } else if has(InterfaceKind::Adb) {
        why.push("interface ff/42/01 (ADB) présente".into());
        (DeviceMode::Adb, Confidence::High)
    } else if has(InterfaceKind::Mtp) {
        why.push("interface MTP présente, pas d'interface ADB".into());
        (DeviceMode::Mtp, Confidence::High)
    } else if samsung && has(InterfaceKind::CdcData) && device.product_id != 0x6860 {
        why.push(format!(
            "PID {:04x} inconnu mais interface CDC Data présente : possible mode Download non répertorié",
            device.product_id
        ));
        (DeviceMode::OdinDownload, Confidence::Low)
    } else if samsung {
        why.push("VID Samsung, aucune interface ADB/MTP/fastboot/Download reconnue".into());
        (DeviceMode::SamsungUnknown, Confidence::Low)
    } else {
        (DeviceMode::NotRelevant, Confidence::High)
    };

    if samsung && has(InterfaceKind::CdcAcm) && mode != DeviceMode::OdinDownload {
        why.push("interface CDC ACM (modem) exposée — non utilisée par frp-diag".into());
    }

    Detection {
        device: device.clone(),
        mode,
        confidence,
        interfaces,
        rationale: why,
    }
}

/// Énumère les appareils USB (lecture sysfs, aucune communication avec
/// l'appareil) et renvoie ceux qui sont pertinents (Samsung, ou exposant
/// ADB/fastboot/MTP), sauf si `all` est vrai.
pub fn scan(all: bool) -> std::io::Result<Vec<(nusb::DeviceInfo, Detection)>> {
    use nusb::MaybeFuture;
    let mut out = Vec::new();
    for info in nusb::list_devices().wait().map_err(std::io::Error::other)? {
        let d = classify(&UsbDeviceSnapshot::from_nusb(&info));
        if all || d.mode != DeviceMode::NotRelevant {
            out.push((info, d));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(json: &str) -> UsbDeviceSnapshot {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn download_mode_fixture() {
        let d = classify(&load(include_str!("../../../fixtures/usb/download-mode-685d.json")));
        assert_eq!(d.mode, DeviceMode::OdinDownload);
        assert_eq!(d.confidence, Confidence::Medium);
    }

    #[test]
    fn mtp_with_modem_fixture() {
        let d = classify(&load(include_str!("../../../fixtures/usb/mtp-modem-6860.json")));
        assert_eq!(d.mode, DeviceMode::Mtp);
        assert!(d.has(InterfaceKind::CdcAcm));
        assert!(!d.has(InterfaceKind::Adb));
    }

    #[test]
    fn mtp_adb_fixture() {
        let d = classify(&load(include_str!("../../../fixtures/usb/mtp-adb-6860.json")));
        assert_eq!(d.mode, DeviceMode::Adb);
    }

    #[test]
    fn fastbootd_google_vid_fixture() {
        let d = classify(&load(include_str!("../../../fixtures/usb/fastbootd-18d1.json")));
        assert_eq!(d.mode, DeviceMode::Fastboot);
    }

    #[test]
    fn non_samsung_is_ignored() {
        let mut s = load(include_str!("../../../fixtures/usb/download-mode-685d.json"));
        s.vendor_id = 0x1d6b;
        s.interfaces.clear();
        assert_eq!(classify(&s).mode, DeviceMode::NotRelevant);
    }

    #[test]
    fn mtp_detected_by_interface_name() {
        let i = InterfaceSnapshot {
            number: 0,
            class: 0xff,
            subclass: 0xff,
            protocol: 0,
            name: Some("MTP".into()),
        };
        assert_eq!(classify_interface(&i), InterfaceKind::Mtp);
    }
}

#[cfg(test)]
mod real_captures {
    use super::*;

    fn load(json: &str) -> UsbDeviceSnapshot {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn real_a33_android_setup_wizard() {
        let d = classify(&load(include_str!("../../../fixtures/usb/real-a33-android-6860.json")));
        assert_eq!(d.mode, DeviceMode::Mtp);
        assert!(d.has(InterfaceKind::CdcAcm));
        assert!(!d.has(InterfaceKind::Adb));
    }

    #[test]
    fn real_a33_download_mode() {
        let s = load(include_str!("../../../fixtures/usb/real-a33-download-685d.json"));
        assert_eq!(s.usb_id(), "04e8:685d");
        let d = classify(&s);
        assert_eq!(d.mode, DeviceMode::OdinDownload);
        assert_eq!(
            d.interfaces,
            vec![(0, InterfaceKind::CdcAcm), (1, InterfaceKind::CdcData)]
        );
    }
}
