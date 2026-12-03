//! Rejoue la session MTP réelle d'un Galaxy A33 (SerialNumber masqué).

use frp_mtp::{RESP_OK, get_device_info};
use frp_transport::ReplayTransport;

#[test]
fn real_a33_get_device_info() {
    let json = include_str!("../../../fixtures/mtp/real-a33-getdeviceinfo.json");
    let mut t = ReplayTransport::from_json(json).unwrap();
    let p = get_device_info(&mut t);
    assert_eq!(p.error, None);
    assert_eq!(p.response_code, Some(RESP_OK));
    let i = p.info.unwrap();
    assert_eq!(i.manufacturer, "samsung");
    assert_eq!(i.model, "SM-A336B");
    // Le répondeur Samsung renvoie le build complet, contrairement à AOSP ("1.0").
    assert_eq!(i.device_version, "A336BXXU4CWB2");
    assert_eq!(i.vendor_extension_id, 6);
    assert!(i.vendor_extension_desc.contains("samsung.com/kies"));
    assert_eq!(i.operations_supported.len(), 35);
    assert!(i.capture_formats.is_empty());
    assert_eq!(i.serial_number, "R".repeat(32));
    assert!(t.is_finished());
}
