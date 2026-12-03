# Connecter le Galaxy A33 sous Linux

## 1. Droits USB (une fois)

`frp-diag list` fonctionne sans droits particuliers (lecture de sysfs). `frp-diag probe` doit
ouvrir `/dev/bus/usb/BBB/DDD` en écriture.

```sh
sudo tee /etc/udev/rules.d/51-samsung.rules <<'EOF'
# Samsung : accès au groupe plugdev ; ModemManager ne doit pas sonder le port.
SUBSYSTEM=="usb", ATTR{idVendor}=="04e8", MODE="0660", GROUP="plugdev", ENV{ID_MM_DEVICE_IGNORE}="1"
EOF
sudo udevadm control --reload-rules && sudo udevadm trigger
id -nG | grep -qw plugdev || sudo usermod -aG plugdev "$USER"   # puis se reconnecter
```

Si ModemManager est installé, il peut envoyer des commandes AT au port CDC ACM du téléphone :
la règle ci-dessus l'en empêche ; sinon `sudo systemctl stop ModemManager` pendant les essais.

Le pilote noyau `cdc_acm` s'attache à l'interface du mode Download ; frp-diag le détache
pendant la session puis le rattache (nusb `detach_and_claim_interface`). Inutile de le blacklister.

## 2. Passer le téléphone en mode Download (A33, sans touche Bixby)

1. Depuis l'assistant de configuration : maintenir **Vol− + Power ~7 s** jusqu'à l'écran noir
   (redémarrage forcé).
2. Dès l'écran noir, relâcher et maintenir **Vol+ et Vol−**, puis **brancher le câble USB relié au PC**.
3. Écran d'avertissement bleu/vert : **appui COURT sur Vol+** = « Continuer ».
   ⚠️ **Ne pas faire d'appui long sur Vol+** : c'est l'entrée du mode de déverrouillage du
   bootloader (efface l'appareil ; normalement indisponible ici car OEM unlock est désactivé).
4. Photographier l'écran Download : les lignes `PRODUCT NAME`, `CURRENT BINARY`, `FRP LOCK`,
   `OEM LOCK`, `KG STATE`, `WARRANTY VOID`, `RP SWREV` ne sont pas lisibles par USB.

Pour sortir du mode Download sans rien faire : **Vol− + Power ~7 s**.

## 3. Détecter et interroger

```sh
frp-diag list                 # doit afficher 04e8:685d  OdinDownload
frp-diag list --json > fixtures/usb/a33-download-real.json   # capture des descripteurs
frp-diag probe                # affiche les commandes prévues et demande confirmation
frp-diag probe --dvif         # ajoute la commande expérimentale DVIF
frp-diag probe --redact       # rapport sans n° de série / DID (pas de transcript)
```

Sorties dans `reports/<date>/` : `report.json`, `report.md`, `pit.bin`, `transcript.json`.
Le transcript peut être copié dans `fixtures/odin/` : il devient un test de non-régression.

## 4. Machine virtuelle (XCP-ng / Xen)

Le téléphone doit être visible **dans la VM** (`frp-diag list --all`). Avec XCP-ng, le passthrough
USB se fait depuis le dom0 (`xe pusb-list`, `xe pusb-param-set passthrough-enabled=true`,
`xe vusb-create`), avec redémarrage de la VM. Attention : le téléphone change de PID en changeant
de mode (≈`6860` en Android, `685d` en Download) et se ré-énumère ; il faut donc probablement
activer le passthrough **pendant qu'il est en mode Download** (hypothèse à vérifier).
Alternative plus simple : exécuter le binaire statique sur une machine physique
(`target/x86_64-unknown-linux-musl/release/frp-diag`, aucune dépendance).
