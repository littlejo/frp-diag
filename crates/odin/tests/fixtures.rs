//! Rejoue chaque transcript de `fixtures/odin/*.json` (sessions réelles
//! enregistrées par `frp-diag probe`, ou synthétiques) et vérifie que la
//! séquence d'octets envoyée par le client est identique à l'enregistrement.
//!
//! Les options de la session sont relues dans le commentaire du transcript
//! (`dvif=… devinfo=… pit=… proto=…`), écrit automatiquement par `probe`.

use std::path::Path;

use frp_odin::{ProbeOptions, probe};
use frp_transport::ReplayTransport;

fn options_from_comment(comment: &str) -> ProbeOptions {
    let mut o = ProbeOptions::default();
    for tok in comment.split_whitespace() {
        match tok.split_once('=') {
            Some(("dvif", v)) => o.dvif = v == "true",
            Some(("devinfo", v)) => o.devinfo = v == "true",
            Some(("pit", v)) => o.pit = v == "true",
            Some(("proto", v)) => o.protocol_version = v.parse().unwrap_or(o.protocol_version),
            _ => {}
        }
    }
    o
}

#[test]
fn replay_all_recorded_sessions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/odin");
    let mut n = 0;
    for entry in std::fs::read_dir(&dir).expect("fixtures/odin") {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let json = std::fs::read_to_string(&path).unwrap();
        let transcript: frp_transport::Transcript = serde_json::from_str(&json).unwrap();
        let opts = options_from_comment(transcript.comment.as_deref().unwrap_or(""));
        let mut t = ReplayTransport::new(transcript);
        let r = probe(&mut t, &opts);
        assert!(r.handshake_ok, "{}: handshake", path.display());
        if opts.pit {
            let raw = r
                .pit_raw
                .as_deref()
                .unwrap_or_else(|| panic!("{}: PIT absente", path.display()));
            frp_pit::parse(raw).unwrap_or_else(|e| panic!("{}: PIT invalide : {e}", path.display()));
        }
        assert!(t.is_finished(), "{}: transcript non entièrement rejoué", path.display());
        n += 1;
    }
    assert!(n > 0, "aucune fixture dans {}", dir.display());
}
