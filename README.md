# frp-diag

Outil de reconnaissance **en lecture seule** pour appareils Samsung (cible initiale : Galaxy A33 5G),
écrit en Rust. Il détecte le mode USB de l'appareil, dialogue en Odin (mode Download) avec un
sous-ensemble de commandes strictement non destructives, lit la table des partitions (PIT) et
produit un rapport JSON + Markdown où chaque constat est qualifié (observé / déduit / hypothèse).

**Hors périmètre, par conception** : flash, effacement, déverrouillage du bootloader, contournement
du FRP. Les commandes Odin correspondantes ne sont pas encodables (voir
[docs/odin-commands.md](docs/odin-commands.md)).

## Architecture

```
crates/
├── transport/  trait Transport (bulk OUT/IN) ; UsbBulkTransport (nusb) ;
│               Recorder (journalise → Transcript JSON) ; ReplayTransport (tests)
├── detect/     photographie des descripteurs USB + classification du mode
│               (Download / ADB / fastboot / MTP) — aucune communication
├── odin/       packet.rs : enum fermée des requêtes autorisées + liste FORBIDDEN
│               client.rs : automate d'état (Fresh → Handshaken → InSession → Closed)
│               info.rs   : parseurs DVIF et devinfo 0x69 (expérimentaux)
│               probe.rs  : séquence de reconnaissance complète
├── mtp/        MTP/PTP : seule opération encodable = GetDeviceInfo (0x1001)
├── pit/        parseur PIT (en-tête, entrées, bloc signataire)
├── diag/       (frp-diag-core) rapport, constats qualifiés, décodage firmware, Markdown
└── cli/        binaire frp-diag (clap)
fixtures/
├── usb/        descripteurs USB (JSON) — synthétiques et réels (real-*, Galaxy A33)
├── odin/       transcripts Odin — rejoués par crates/odin/tests/fixtures.rs
├── mtp/        transcript MTP GetDeviceInfo réel — rejoué par crates/mtp/tests/
└── pit/        PIT réelle du Galaxy A33
```

Garanties de lecture seule :

1. `frp-odin` n'expose aucune écriture brute : seules les variantes de `Request` sont encodables.
2. Un test vérifie qu'aucune variante n'encode une commande de `FORBIDDEN`.
3. L'automate d'état refuse toute requête hors séquence (ex. bloc PIT hors dump).
4. `probe` refuse un appareil qui n'est pas classé en mode Download, affiche les commandes
   prévues et demande confirmation.
5. Chaque session réelle est enregistrée (`transcript.json`) et peut être rejouée en test.

## Commandes

| Commande | Communication avec l'appareil |
|---|---|
| `frp-diag list [--all] [--json]` | Aucune (sysfs) |
| `frp-diag report [--out DIR] [--redact]` | Aucune |
| `frp-diag probe [--device BUS:ADDR] [--dvif] [--devinfo] [--no-pit] [--yes] [--out DIR] [--redact]` | Odin lecture seule |
| `frp-diag mtp-info [--device BUS:ADDR] [--yes] [--out DIR] [--redact]` | MTP `GetDeviceInfo` uniquement, hors session |
| `frp-diag replay transcript.json [options probe]` | Aucune |
| `frp-diag replay-mtp transcript.json` | Aucune |
| `frp-diag parse-pit fichier.pit [--json]` | Aucune |

Mise en place Linux et passage en mode Download : [docs/linux-setup.md](docs/linux-setup.md).

## Compilation

```sh
cargo test --workspace
cargo build --release                                   # binaire glibc
cargo build --release --target x86_64-unknown-linux-musl  # binaire statique portable
```

nusb est en pur Rust (usbfs) : aucune dépendance à libusb.

## Références

- samsung-docs (protocole Odin, PIT) : https://github.com/Samsung-Loki/samsung-docs
- Heimdall, fork maintenu : https://git.sr.ht/~grimler/Heimdall
- Thor : https://github.com/Samsung-Loki/Thor
- nusb : https://github.com/kevinmehall/nusb
- AOSP ADB / fastboot (classes d'interface ff/42/01 et ff/42/03) : `packages/modules/adb`, `system/core/fastboot`
