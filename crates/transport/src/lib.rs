//! Transport bulk USB pour frp-diag.
//!
//! Le trait [`Transport`] est volontairement minimal : une écriture bulk OUT et
//! une lecture bulk IN. Les protocoles (Odin…) sont écrits contre ce trait, ce
//! qui permet de les tester avec [`ReplayTransport`] sans appareil.
//!
//! [`Recorder`] enveloppe n'importe quel transport et journalise tous les
//! échanges dans un [`Transcript`] JSON : une session réelle enregistrée devient
//! directement une fixture de test.

use std::time::Duration;

use serde::{Deserialize, Serialize};

mod usb;

pub use usb::{UsbBulkTransport, UsbOpenError};

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("délai dépassé ({0:?})")]
    Timeout(Duration),
    #[error("erreur de transfert USB : {0}")]
    Usb(String),
    #[error("rejeu : {0}")]
    Replay(String),
}

pub trait Transport {
    /// Envoie `data` sur l'endpoint bulk OUT.
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<(), TransportError>;

    /// Lit au plus `max_len` octets sur l'endpoint bulk IN. Une lecture se
    /// termine au premier paquet court : la longueur reçue peut être inférieure
    /// à `max_len`, et vaut 0 pour un paquet de longueur nulle (ZLP).
    fn read(&mut self, max_len: usize, timeout: Duration) -> Result<Vec<u8>, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<(), TransportError> {
        (**self).write(data, timeout)
    }
    fn read(&mut self, max_len: usize, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        (**self).read(max_len, timeout)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Out,
    In,
}

/// Un échange bulk. Pour une lecture, `data` est ce qui a été reçu ;
/// `error` est renseigné si la lecture a échoué (ex. délai dépassé).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub dir: Direction,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub events: Vec<Event>,
}

/// Journalise tous les échanges du transport sous-jacent.
pub struct Recorder<T> {
    inner: T,
    pub transcript: Transcript,
}

impl<T> Recorder<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            transcript: Transcript::default(),
        }
    }
}

impl<T: Transport> Transport for Recorder<T> {
    fn write(&mut self, data: &[u8], timeout: Duration) -> Result<(), TransportError> {
        let res = self.inner.write(data, timeout);
        self.transcript.events.push(Event {
            dir: Direction::Out,
            data: data.to_vec(),
            error: res.as_ref().err().map(ToString::to_string),
        });
        res
    }

    fn read(&mut self, max_len: usize, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        let res = self.inner.read(max_len, timeout);
        self.transcript.events.push(Event {
            dir: Direction::In,
            data: res.as_ref().map(Clone::clone).unwrap_or_default(),
            error: res.as_ref().err().map(ToString::to_string),
        });
        res
    }
}

/// Rejoue un [`Transcript`] : chaque écriture doit correspondre octet pour
/// octet à l'événement OUT attendu, chaque lecture renvoie l'événement IN
/// suivant. Toute divergence est une erreur, ce qui fait des fixtures un test
/// de non-régression sur les octets réellement envoyés au téléphone.
pub struct ReplayTransport {
    events: std::vec::IntoIter<Event>,
    pub position: usize,
}

impl ReplayTransport {
    pub fn new(transcript: Transcript) -> Self {
        Self {
            events: transcript.events.into_iter(),
            position: 0,
        }
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        Ok(Self::new(serde_json::from_str(json)?))
    }

    /// Vrai si tous les événements du transcript ont été consommés.
    pub fn is_finished(&mut self) -> bool {
        self.events.as_slice().is_empty()
    }

    fn next(&mut self, expected: Direction) -> Result<Event, TransportError> {
        let ev = self.events.next().ok_or_else(|| {
            TransportError::Replay(format!(
                "événement #{} {expected:?} demandé mais transcript terminé",
                self.position
            ))
        })?;
        if ev.dir != expected {
            return Err(TransportError::Replay(format!(
                "événement #{} : attendu {:?}, demandé {expected:?}",
                self.position, ev.dir
            )));
        }
        self.position += 1;
        Ok(ev)
    }
}

impl Transport for ReplayTransport {
    fn write(&mut self, data: &[u8], _timeout: Duration) -> Result<(), TransportError> {
        let pos = self.position;
        let ev = self.next(Direction::Out)?;
        if ev.data != data {
            return Err(TransportError::Replay(format!(
                "événement #{pos} : octets envoyés différents du transcript\n  attendu : {}\n  envoyé  : {}",
                hex_bytes::encode(&ev.data[..ev.data.len().min(32)]),
                hex_bytes::encode(&data[..data.len().min(32)]),
            )));
        }
        Ok(())
    }

    fn read(&mut self, max_len: usize, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        let ev = self.next(Direction::In)?;
        if let Some(err) = ev.error {
            return Err(if err.starts_with("délai") {
                TransportError::Timeout(timeout)
            } else {
                TransportError::Usb(err)
            });
        }
        if ev.data.len() > max_len {
            return Err(TransportError::Replay(format!(
                "lecture de {} octets alors que max_len = {max_len}",
                ev.data.len()
            )));
        }
        Ok(ev.data)
    }
}

pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if !s.len().is_multiple_of(2) {
            return Err("longueur hexadécimale impaire".into());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
            .collect()
    }

    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        decode(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Duration = Duration::from_millis(10);

    fn transcript() -> Transcript {
        Transcript {
            comment: None,
            events: vec![
                Event {
                    dir: Direction::Out,
                    data: b"ODIN".to_vec(),
                    error: None,
                },
                Event {
                    dir: Direction::In,
                    data: b"LOKE".to_vec(),
                    error: None,
                },
            ],
        }
    }

    #[test]
    fn replay_accepts_matching_exchange() {
        let mut t = ReplayTransport::new(transcript());
        t.write(b"ODIN", T).unwrap();
        assert_eq!(t.read(512, T).unwrap(), b"LOKE");
        assert!(t.is_finished());
    }

    #[test]
    fn replay_rejects_unexpected_bytes() {
        let mut t = ReplayTransport::new(transcript());
        assert!(matches!(t.write(b"THOR", T), Err(TransportError::Replay(_))));
    }

    #[test]
    fn replay_rejects_wrong_direction() {
        let mut t = ReplayTransport::new(transcript());
        assert!(t.read(512, T).is_err());
    }

    #[test]
    fn recorder_roundtrips_through_json() {
        let mut rec = Recorder::new(ReplayTransport::new(transcript()));
        rec.write(b"ODIN", T).unwrap();
        rec.read(512, T).unwrap();
        let json = serde_json::to_string(&rec.transcript).unwrap();
        assert!(json.contains("\"4f44494e\""));
        let mut again = ReplayTransport::from_json(&json).unwrap();
        again.write(b"ODIN", T).unwrap();
        assert_eq!(again.read(512, T).unwrap(), b"LOKE");
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(
            hex_bytes::decode(&hex_bytes::encode(&[0, 0xff, 0x12])).unwrap(),
            [0, 0xff, 0x12]
        );
        assert!(hex_bytes::decode("abc").is_err());
    }
}
