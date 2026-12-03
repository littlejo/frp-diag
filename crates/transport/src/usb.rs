//! Transport bulk réel au-dessus de nusb (usbfs sous Linux, sans libusb).

use std::time::Duration;

use nusb::MaybeFuture;
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, Direction as UsbDir, In, Out, TransferError};

use crate::{Transport, TransportError};

#[derive(Debug, thiserror::Error)]
pub enum UsbOpenError {
    #[error("impossible d'ouvrir le périphérique : {0} (droits sur /dev/bus/usb ? voir docs/linux-setup.md)")]
    Open(nusb::Error),
    #[error("lecture de la configuration USB impossible : {0}")]
    Config(String),
    #[error("aucune interface de la classe attendue avec deux endpoints bulk")]
    NoBulkInterface,
    #[error("impossible de réserver l'interface {iface} : {err}")]
    Claim { iface: u8, err: nusb::Error },
    #[error("endpoint 0x{addr:02x} indisponible : {err}")]
    Endpoint { addr: u8, err: nusb::Error },
}

/// Interface bulk ouverte sur un appareil en mode Download.
///
/// L'interface est réservée avec `detach_and_claim_interface` : sous Linux,
/// le pilote `cdc_acm` qui s'y attache est détaché, puis rattaché
/// automatiquement par nusb à la libération (drop).
pub struct UsbBulkTransport {
    pub interface_number: u8,
    pub ep_in_addr: u8,
    pub ep_out_addr: u8,
    ep_in: nusb::Endpoint<Bulk, In>,
    ep_out: nusb::Endpoint<Bulk, Out>,
    _iface: nusb::Interface,
}

impl UsbBulkTransport {
    /// Ouvre la première interface de classe CDC Data (0x0A) possédant un
    /// endpoint bulk IN et un bulk OUT — c'est ainsi que Heimdall
    /// (`BridgeManager::FindDeviceInterface`) et Thor (`Linux.Initialize`)
    /// trouvent l'interface Odin. À n'utiliser qu'en mode Download : en mode
    /// Android, l'interface CDC Data est le port modem.
    pub fn open(info: &nusb::DeviceInfo) -> Result<Self, UsbOpenError> {
        Self::open_class(info, (0x0a, None, None))
    }

    /// Ouvre l'interface MTP/PTP (Still Image, 06/01/01).
    pub fn open_mtp(info: &nusb::DeviceInfo) -> Result<Self, UsbOpenError> {
        Self::open_class(info, (0x06, Some(0x01), Some(0x01)))
    }

    /// Ouvre la première interface dont (classe, sous-classe, protocole)
    /// correspond et qui possède un endpoint bulk IN et un bulk OUT.
    fn open_class(info: &nusb::DeviceInfo, want: (u8, Option<u8>, Option<u8>)) -> Result<Self, UsbOpenError> {
        let device = info.open().wait().map_err(UsbOpenError::Open)?;
        let config = device
            .active_configuration()
            .map_err(|e| UsbOpenError::Config(e.to_string()))?;

        let mut found = None;
        for iface in config.interfaces() {
            for alt in iface.alt_settings() {
                let (class, sub, proto) = want;
                if alt.class() != class
                    || sub.is_some_and(|v| alt.subclass() != v)
                    || proto.is_some_and(|v| alt.protocol() != v)
                {
                    continue;
                }
                let mut ep_in = None;
                let mut ep_out = None;
                for ep in alt.endpoints() {
                    if ep.transfer_type() != TransferType::Bulk {
                        continue;
                    }
                    match ep.direction() {
                        UsbDir::In => ep_in = Some(ep.address()),
                        UsbDir::Out => ep_out = Some(ep.address()),
                    }
                }
                if let (Some(i), Some(o)) = (ep_in, ep_out) {
                    found = Some((alt.interface_number(), i, o));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let (iface_num, ep_in_addr, ep_out_addr) = found.ok_or(UsbOpenError::NoBulkInterface)?;

        let iface = device
            .detach_and_claim_interface(iface_num)
            .wait()
            .map_err(|err| UsbOpenError::Claim { iface: iface_num, err })?;
        let ep_in = iface
            .endpoint::<Bulk, In>(ep_in_addr)
            .map_err(|err| UsbOpenError::Endpoint { addr: ep_in_addr, err })?;
        let ep_out = iface
            .endpoint::<Bulk, Out>(ep_out_addr)
            .map_err(|err| UsbOpenError::Endpoint { addr: ep_out_addr, err })?;

        Ok(Self {
            interface_number: iface_num,
            ep_in_addr,
            ep_out_addr,
            ep_in,
            ep_out,
            _iface: iface,
        })
    }
}

fn map_err(e: TransferError) -> TransportError {
    TransportError::Usb(e.to_string())
}

impl Transport for UsbBulkTransport {
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<(), TransportError> {
        self.ep_out.submit(Buffer::from(data.to_vec()));
        match self.ep_out.wait_next_complete(timeout) {
            Some(c) => c.status.map_err(map_err),
            None => {
                self.ep_out.cancel_all();
                let _ = self.ep_out.wait_next_complete(Duration::from_secs(1));
                Err(TransportError::Timeout(timeout))
            }
        }
    }

    fn read(&mut self, max_len: usize, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        // nusb exige une longueur demandée multiple de la taille max de paquet.
        let mps = self.ep_in.max_packet_size().max(1);
        let requested = max_len.max(1).div_ceil(mps) * mps;
        self.ep_in.submit(Buffer::new(requested));
        match self.ep_in.wait_next_complete(timeout) {
            Some(c) => {
                c.status.map_err(map_err)?;
                let mut v = c.buffer.into_vec();
                v.truncate(c.actual_len);
                if v.len() > max_len {
                    return Err(TransportError::Usb(format!(
                        "reçu {} octets, {max_len} attendus au plus",
                        v.len()
                    )));
                }
                Ok(v)
            }
            None => {
                // Annule le transfert en attente pour qu'il ne capture pas la
                // réponse suivante.
                self.ep_in.cancel_all();
                let _ = self.ep_in.wait_next_complete(Duration::from_secs(1));
                Err(TransportError::Timeout(timeout))
            }
        }
    }
}
