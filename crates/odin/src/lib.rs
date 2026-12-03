//! Protocole Odin (mode Download Samsung) — sous-ensemble en lecture seule.
//!
//! Références :
//! - samsung-docs : <https://github.com/Samsung-Loki/samsung-docs> (`docs/Odin/`)
//! - Heimdall (fork Grimler) : <https://git.sr.ht/~grimler/Heimdall> (`BridgeManager.cpp`)
//! - Thor : <https://github.com/Samsung-Loki/Thor> (`Protocols/Odin.cs`)
//!
//! Voir `docs/odin-commands.md` pour la matrice commande × source × statut.

pub mod client;
pub mod info;
pub mod packet;
pub mod probe;

pub use client::{OdinClient, OdinError, SessionInfo, State};
pub use probe::{ProbeOptions, ProbeResult, probe};
