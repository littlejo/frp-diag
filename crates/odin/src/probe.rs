//! Séquence de reconnaissance complète en lecture seule.
//!
//! Séquence par défaut (identique à `heimdall print-pit --no-reboot`, sans le
//! paquet « file part size ») :
//!
//! ```text
//! ODIN → LOKE
//! 0x64/0x00 BeginSession
//! 0x65/0x01 PitDumpRequest, 0x65/0x02 × n, 0x65/0x03 PitDumpEnd
//! 0x67/0x00 EndSession (sans reboot)
//! ```
//!
//! Options expérimentales : `DVIF` avant le handshake, dump devinfo 0x69.

use frp_transport::Transport;
use serde::Serialize;

use crate::client::{OdinClient, OdinError, SessionInfo, State};
use crate::info::{self, DevInfo, Dvif};
use crate::packet::DEFAULT_PROTOCOL_VERSION;

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub protocol_version: u32,
    pub dvif: bool,
    pub devinfo: bool,
    pub pit: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            dvif: false,
            devinfo: false,
            pit: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StepLog {
    pub step: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProbeResult {
    pub steps: Vec<StepLog>,
    pub handshake_ok: bool,
    pub dvif: Option<Dvif>,
    pub session: Option<SessionInfo>,
    /// Version de protocole annoncée dans BeginSession.
    pub announced_protocol: Option<u32>,
    #[serde(skip)]
    pub pit_raw: Option<Vec<u8>>,
    #[serde(skip)]
    pub devinfo_raw: Option<Vec<u8>>,
    pub devinfo: Option<DevInfo>,
    pub session_closed: bool,
}

impl ProbeResult {
    fn log<T>(&mut self, step: &'static str, r: &Result<T, OdinError>, ok_detail: impl FnOnce(&T) -> String) {
        let (ok, detail) = match r {
            Ok(v) => (true, ok_detail(v)),
            Err(e) => (false, e.to_string()),
        };
        self.steps.push(StepLog { step, ok, detail });
    }
}

pub fn probe<T: Transport>(transport: T, opts: &ProbeOptions) -> ProbeResult {
    let mut c = OdinClient::new(transport);
    let mut res = ProbeResult::default();

    if opts.dvif {
        let r = c.query_dvif();
        res.log("DVIF (expérimental)", &r, |s| format!("{} octets", s.len()));
        if let Ok(raw) = r {
            res.dvif = Some(info::parse_dvif(&raw));
        }
    }

    let r = c.handshake();
    res.log("Handshake ODIN/LOKE", &r, |_| {
        "LOKE reçu : mode Download confirmé".into()
    });
    if r.is_err() {
        return res;
    }
    res.handshake_ok = true;

    let r = c.begin_session(opts.protocol_version);
    res.log("BeginSession 0x64/0x00", &r, |s| {
        format!(
            "réponse 0x{:08x}, protocole v{}, LZ4 {}",
            s.raw,
            s.protocol_version,
            if s.lz4_supported { "oui" } else { "non" }
        )
    });
    match r {
        Ok(s) => {
            res.session = Some(s);
            res.announced_protocol = Some(opts.protocol_version);
        }
        Err(_) => return res,
    }

    if opts.pit {
        let r = c.dump_pit();
        res.log("Dump PIT 0x65", &r, |d| format!("{} octets", d.len()));
        res.pit_raw = r.ok();
    }

    if opts.devinfo && c.state() == State::InSession {
        let r = c.dump_devinfo();
        res.log("Dump devinfo 0x69 (expérimental)", &r, |d| {
            format!("{} octets", d.len())
        });
        if let Ok(raw) = r {
            match info::parse_devinfo(&raw) {
                Ok(d) => res.devinfo = Some(d),
                Err(e) => res.steps.push(StepLog {
                    step: "Parse devinfo",
                    ok: false,
                    detail: e,
                }),
            }
            res.devinfo_raw = Some(raw);
        }
    }

    // On tente toujours de fermer proprement la session ouverte.
    if c.state() == State::InSession {
        let r = c.end_session();
        res.log("EndSession 0x67/0x00 (sans reboot)", &r, |_| "session fermée".into());
        res.session_closed = r.is_ok();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::OdinClient;
    use crate::packet::Request;
    use frp_transport::{Direction, Event, ReplayTransport, Transcript};

    fn out(d: &[u8]) -> Event {
        Event {
            dir: Direction::Out,
            data: d.to_vec(),
            error: None,
        }
    }
    fn inn(d: &[u8]) -> Event {
        Event {
            dir: Direction::In,
            data: d.to_vec(),
            error: None,
        }
    }
    fn timeout() -> Event {
        Event {
            dir: Direction::In,
            data: vec![],
            error: Some("délai dépassé".into()),
        }
    }
    fn resp(t: u32, v: u32) -> Event {
        let mut b = t.to_le_bytes().to_vec();
        b.extend_from_slice(&v.to_le_bytes());
        inn(&b)
    }
    fn req(r: Request) -> Event {
        out(&r.encode())
    }

    /// Transcript synthétique d'une session complète avec la PIT d'exemple.
    pub(crate) fn synthetic_session(pit: &[u8]) -> Transcript {
        let mut ev = vec![
            out(b"ODIN"),
            inn(b"LOKE"),
            req(Request::BeginSession { protocol_version: 4 }),
            resp(0x64, 0x0004_8000),
        ];
        ev.push(req(Request::PitDumpRequest));
        ev.push(resp(0x65, pit.len() as u32));
        for (i, chunk) in pit.chunks(500).enumerate() {
            ev.push(req(Request::PitDumpBlock(i as u32)));
            ev.push(inn(chunk));
        }
        ev.push(inn(&[])); // ZLP
        ev.push(req(Request::PitDumpEnd));
        ev.push(resp(0x65, 0));
        ev.push(req(Request::EndSession));
        ev.push(resp(0x67, 0));
        Transcript {
            comment: Some("synthétique".into()),
            events: ev,
        }
    }

    #[test]
    fn full_probe_on_synthetic_session() {
        let pit = frp_pit_sample();
        let mut t = ReplayTransport::new(synthetic_session(&pit));
        let r = probe(&mut t, &ProbeOptions::default());
        assert!(r.handshake_ok);
        let s = r.session.unwrap();
        assert_eq!(s.protocol_version, 4);
        assert!(s.lz4_supported);
        assert_eq!(r.pit_raw.as_deref(), Some(pit.as_slice()));
        assert!(r.session_closed);
        assert!(
            t.is_finished(),
            "toutes les étapes du transcript doivent être consommées"
        );
    }

    #[test]
    fn zlp_absent_is_tolerated() {
        let pit = frp_pit_sample();
        let mut tr = synthetic_session(&pit);
        let zlp = tr
            .events
            .iter()
            .position(|e| e.dir == Direction::In && e.data.is_empty())
            .unwrap();
        tr.events[zlp] = timeout();
        let mut t = ReplayTransport::new(tr);
        let r = probe(&mut t, &ProbeOptions::default());
        assert!(r.pit_raw.is_some());
        assert!(t.is_finished());
    }

    #[test]
    fn device_failure_on_pit_still_ends_session() {
        let ev = vec![
            out(b"ODIN"),
            inn(b"LOKE"),
            req(Request::BeginSession { protocol_version: 4 }),
            resp(0x64, 0x0004_0000),
            req(Request::PitDumpRequest),
            resp(0xff, 0x1234),
            req(Request::EndSession),
            resp(0x67, 0),
        ];
        let mut t = ReplayTransport::new(Transcript {
            comment: None,
            events: ev,
        });
        let r = probe(&mut t, &ProbeOptions::default());
        assert!(r.pit_raw.is_none());
        assert!(r.steps.iter().any(|s| !s.ok && s.detail.contains("0x00001234")));
        assert!(r.session_closed);
        assert!(t.is_finished());
    }

    #[test]
    fn bad_handshake_stops_everything() {
        let ev = vec![out(b"ODIN"), inn(b"NOPE")];
        let mut t = ReplayTransport::new(Transcript {
            comment: None,
            events: ev,
        });
        let r = probe(&mut t, &ProbeOptions::default());
        assert!(!r.handshake_ok);
        assert!(r.session.is_none());
        assert!(t.is_finished(), "rien ne doit être envoyé après un handshake raté");
    }

    #[test]
    fn state_machine_blocks_out_of_order_requests() {
        // Transcript vide : toute écriture ferait échouer le rejeu.
        let mut t = ReplayTransport::new(Transcript::default());
        let mut c = OdinClient::new(&mut t);
        assert!(matches!(c.dump_pit(), Err(OdinError::State { .. })));
        assert!(matches!(c.end_session(), Err(OdinError::State { .. })));
        assert!(matches!(c.begin_session(4), Err(OdinError::State { .. })));
        assert_eq!(t.position, 0, "aucun octet ne doit avoir été envoyé");
    }

    #[test]
    fn dvif_then_handshake() {
        let ev = vec![
            out(b"DVIF"),
            inn(b"@#MODEL=SM-A336B;SALES=XEF@#"),
            timeout(),
            out(b"ODIN"),
            inn(b"LOKE"),
            req(Request::BeginSession { protocol_version: 4 }),
            resp(0x64, 0x0004_0000),
            req(Request::EndSession),
            resp(0x67, 0),
        ];
        let mut t = ReplayTransport::new(Transcript {
            comment: None,
            events: ev,
        });
        let opts = ProbeOptions {
            dvif: true,
            pit: false,
            ..Default::default()
        };
        let r = probe(&mut t, &opts);
        assert_eq!(r.dvif.unwrap().fields["MODEL"], "SM-A336B");
        assert!(r.session_closed);
        assert!(t.is_finished());
    }

    fn frp_pit_sample() -> Vec<u8> {
        // PIT minimale valide (magic + 0 entrée), paddée à 1200 octets pour
        // exercer un dernier bloc partiel (1200 = 2×500 + 200).
        let mut v = 0x1234_9876u32.to_le_bytes().to_vec();
        v.resize(1200, 0);
        v
    }
}
