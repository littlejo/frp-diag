# Commandes Odin : sources, statut, usage dans frp-diag

Sources consultées le 2026-12-03 :

| Abréviation | Dépôt | Révision |
|---|---|---|
| **SD** | [Samsung-Loki/samsung-docs](https://github.com/Samsung-Loki/samsung-docs) `docs/Odin/*.md`, `docs/PIT.md` | `71c5703` (2024-07-20) |
| **HG** | [~grimler/Heimdall](https://git.sr.ht/~grimler/Heimdall) `heimdall/source/*`, `libpit/` | `8f3044d` (2026-08-31) |
| **TH** | [Samsung-Loki/Thor](https://github.com/Samsung-Loki/Thor) `Protocols/Odin.cs`, `Platform/Linux.cs` | `2993002` (2025-06-07) |

Format commun : paquets de contrôle de **1024 octets** (`u32 type`, `u32 commande`, arguments, zéros) ;
réponses de **8 octets** (`u32 type`, `u32 valeur`), type `0xFF` = échec. Little-endian.

## Commandes émises par frp-diag

| Commande | Octets | SD | HG | TH | Statut | Effet sur l'appareil |
|---|---|---|---|---|---|---|
| Handshake | `ODIN` → `LOKE` | ✔ | ✔ `InitialiseProtocol` | ✔ `Handshake` | Vérifié (3 sources) | Aucun |
| BeginSession | `0x64/0x00` + version | ✔ | ✔ (version 4) | ✔ (version `int.MaxValue`) | Vérifié | Ouvre une session en RAM |
| PIT dump request | `0x65/0x01` → taille | ✔ | ✔ `ReceivePitFile` | ✔ `DumpPIT` | Vérifié | Lecture |
| PIT dump block | `0x65/0x02` + index → 500 o | ✔ | ✔ | ✔ | Vérifié | Lecture |
| PIT dump end | `0x65/0x03` | ✔ | ✔ | ✔ | Vérifié | Aucun |
| EndSession | `0x67/0x00` | ✔ | ✔ `EndSession(false)` | ✔ | Vérifié | Ferme la session, **pas de reboot** |
| DVIF | `DVIF` (texte, pré-handshake) | ✔ | ✘ | ✘ | **Vérifié sur SM-A336B** (`--dvif`, opt-in) | Lecture ; handshake et session normaux ensuite |
| Devinfo | `0x69/0x00`, `0x69/0x01`, `0x69/0x02` | ✔ | ✘ | ✘ | **Expérimental** (`--devinfo`) | Lecture (supposée) |

frp-diag **n'envoie pas** `0x64/0x05` (Set File Part Size), que Heimdall et Thor envoient après
BeginSession : il ne sert qu'aux transferts de fichiers.

### Piège : `0x65/0x02` a deux sens

Selon SD, `0x65/0x02` est « Dump PIT block » après `0x65/0x01`, mais « Begin PIT flash (taille) »
après `0x65/0x00`. Le client (`crates/odin/src/client.rs`) n'émet `PitDumpBlock` qu'à l'intérieur de
`dump()`, immédiatement après un `PitDumpRequest` accepté, et `0x65/0x00` n'est pas encodable.
Recommandation : redémarrer en mode Download avant un `probe` si un autre outil (Odin, Heimdall)
a été interrompu juste avant.

## Commandes connues et interdites

Listées dans `crates/odin/src/packet.rs` (`FORBIDDEN`, `FORBIDDEN_TEXT`) ; un test vérifie qu'aucune
requête encodable n'y correspond.

| Commande | Description (SD) | Raison |
|---|---|---|
| `0x64/0x01` | « Flash count reset » (SD, TH) — « DeviceType ? » (HG) | **Sources contradictoires** ; modifie un compteur |
| `0x64/0x02` | Set Total Bytes | Prépare un flash |
| `0x64/0x05` | Set File Part Size | Inutile hors flash |
| `0x64/0x07` | Erase userdata | **Réinitialisation d'usine** |
| `0x64/0x08` | Enable T-Flash | Redirige le flash |
| `0x64/0x09` | Change region code | Modifie la CSC |
| `0x65/0x00` | Request PIT flash | Réécrit la table des partitions |
| `0x66/*` | File transfer | Flash de partition |
| `0x67/0x01..03` | Reboot / Reboot into Odin / Shutdown | Change l'état |
| `PROMPT…` | `getenv`/`setenv`/`saveenv`/`reset` du bootloader | Modifie l'environnement |
| `SECCMD` | `0x01` force le bit de garantie, `0x02` efface le jeton EMC | **Irréversible** |
| `RESET`, `ROOTING`, `ATQ0` | Extinction / inconnu | Effets non documentés |

## Divergences relevées entre sources

1. **`0x64/0x01`** : nommé `kDeviceType = 1, // ?` dans HG (`SessionSetupPacket.h`), « Flash count
   reset » dans SD, et envoyé par TH après chaque flash (`ResetFlashCount`). Sémantique incertaine.
2. **Thor `SetRegionCode`** envoie `0x64/0x08` (= Enable T-Flash selon SD) au lieu de `0x64/0x09`.
   Bug probable dans Thor, illustrant qu'aucune implémentation ne doit être prise pour référence seule.
3. **BeginSession** : HG annonce la version 4, TH `int.MaxValue` pour obtenir la version du
   bootloader. frp-diag utilise 4 par défaut (`--protocol-version` pour changer).
4. **En-tête PIT octets 24‑28** : « reserved u32 » (SD) / `luCount` u16 (HG).
5. **DVIF et 0x69** : uniquement dans SD, aucune implémentation publique trouvée dans HG ni TH.
6. **Format DVIF réel ≠ SD** (SM-A336B, bootloader A336BXXU4CWB2, 2026-12-03) : un seul segment
   `@#…;@#` de 184 octets (champs stockage `UN`/`CAPA`/`PRODUCT` mêlés au reste, `;` final),
   pas de `RAND`, champs non documentés `PROV=PASS` et `NAD_TEMP`, et `VENDOR` désigne le
   fabricant du stockage (`SKhynix`), pas celui du SoC. `MODEL`, `SALES` et `VER` concordent avec
   l'écran Download, le bloc signataire PIT et l'empreinte du Recovery.
7. **BeginSession** : version 4 annoncée, réponse `0x00038000` → bootloader en protocole **v3**,
   LZ4 accepté (même valeur dans les deux sessions réelles).

## Ce qu'Odin n'expose pas

Aucune commande documentée ne renvoie `FRP LOCK`, `OEM LOCK`, `KG STATE`, `WARRANTY VOID` ni
`RP SWREV` (DVIF non plus). Elles doivent être relevées à l'écran Download.
Le champ `KillSwitchMagic` du bloc signataire de la PIT (`frp`/`ral`) décrit le type de verrou prévu
par le build, **pas** son état courant.
