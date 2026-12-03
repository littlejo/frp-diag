use std::fmt::Write;

use crate::{Certainty, Report};

fn certainty(c: Certainty) -> &'static str {
    match c {
        Certainty::Observed => "**[observé]**",
        Certainty::Inferred => "**[déduit]**",
        Certainty::Hypothesis => "**[hypothèse]**",
    }
}

/// Échappe le caractère `|` pour les cellules de tableau.
fn cell(s: &str) -> String {
    s.replace('|', "\\|")
}

pub fn render_markdown(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Rapport frp-diag\n");
    let _ = writeln!(s, "- Outil : {}", r.tool);
    let _ = writeln!(s, "- Date : {}", r.generated_at);
    let _ = writeln!(
        s,
        "- Mode : lecture seule ({})",
        if r.read_only { "aucune écriture" } else { "?" }
    );
    if r.redacted {
        let _ = writeln!(s, "- Identifiants uniques masqués");
    }

    let _ = writeln!(s, "\n## Identité\n\n| Champ | Valeur | Source |\n|---|---|---|");
    let id = &r.identity;
    for (k, v) in [
        ("Fabricant", &id.manufacturer),
        ("Modèle", &id.model),
        ("Build installé", &id.build),
        ("CSC", &id.csc),
        ("Protocole Odin", &id.odin_protocol),
    ] {
        match v {
            Some(v) => {
                let _ = writeln!(s, "| {k} | {} | {} |", cell(&v.value), v.source);
            }
            None => {
                let _ = writeln!(s, "| {k} | — | non disponible dans ce mode |");
            }
        }
    }
    let _ = writeln!(
        s,
        "\nNon disponibles par USB : version d'Android (en-tête du Recovery) et état des verrous \
         FRP / OEM / KnoxGuard (écran du mode Download)."
    );

    let _ = writeln!(s, "\n## Constats\n");
    for f in &r.findings {
        let _ = writeln!(s, "- {} `{}` — {}", certainty(f.certainty), f.topic, f.text);
    }

    let _ = writeln!(s, "\n## Appareils USB détectés\n");
    if r.devices.is_empty() {
        let _ = writeln!(s, "_Aucun._");
    }
    for d in &r.devices {
        let dev = &d.device;
        let _ = writeln!(
            s,
            "### {} — bus {} adresse {}\n\n- Mode : `{:?}` (confiance {:?})\n- Fabricant / produit : {} / {}\n- N° de série USB : {}",
            dev.usb_id(),
            dev.bus,
            dev.address,
            d.mode,
            d.confidence,
            dev.manufacturer.as_deref().unwrap_or("?"),
            dev.product.as_deref().unwrap_or("?"),
            dev.serial.as_deref().unwrap_or("?"),
        );
        for why in &d.rationale {
            let _ = writeln!(s, "- {why}");
        }
        let _ = writeln!(
            s,
            "\n| Interface | Classe | Sous-classe | Protocole | Nom | Fonction |\n|---|---|---|---|---|---|"
        );
        for (i, (_, kind)) in dev.interfaces.iter().zip(&d.interfaces) {
            let _ = writeln!(
                s,
                "| {} | 0x{:02x} | 0x{:02x} | 0x{:02x} | {} | {:?} |",
                i.number,
                i.class,
                i.subclass,
                i.protocol,
                cell(i.name.as_deref().unwrap_or("")),
                kind
            );
        }
        let _ = writeln!(s);
    }

    if let Some(o) = &r.odin {
        let _ = writeln!(s, "## Session Odin ({})\n", o.device.usb_id());
        let _ = writeln!(s, "| Étape | Résultat | Détail |\n|---|---|---|");
        for st in &o.probe.steps {
            let _ = writeln!(
                s,
                "| {} | {} | {} |",
                st.step,
                if st.ok { "OK" } else { "ÉCHEC" },
                cell(&st.detail)
            );
        }

        if let Some(dv) = &o.probe.dvif {
            let _ = writeln!(s, "\n### DVIF (expérimental)\n\n| Clé | Valeur |\n|---|---|");
            for (k, v) in &dv.fields {
                let _ = writeln!(s, "| {k} | {} |", cell(v));
            }
        }
        if let Some(di) = &o.probe.devinfo {
            let _ = writeln!(s, "\n### Devinfo 0x69 (expérimental)\n\n| Type | Valeur |\n|---|---|");
            for it in &di.items {
                let _ = writeln!(s, "| {} ({}) | {} |", it.kind_name, it.kind, cell(&it.value));
            }
            for w in &di.warnings {
                let _ = writeln!(s, "\n> {w}");
            }
        }

        if let Some(pit) = &o.pit {
            let _ = writeln!(
                s,
                "\n### PIT\n\n- Taille : {} octets\n- GANG : `{}` — projet : `{}`\n- Fichier brut : {}",
                pit.total_len,
                pit.gang_name,
                pit.project_name,
                o.pit_file.as_deref().unwrap_or("non sauvegardé")
            );
            if let Some(sg) = &pit.signer {
                let _ = writeln!(
                    s,
                    "- Signataire : modèle `{}`, version `{}`, build `{}`, variante `{}`, kill switch `{}`, binaire `{}`",
                    sg.model_name,
                    sg.version_name,
                    sg.build_time,
                    sg.build_variant,
                    sg.kill_switch_magic,
                    sg.binary_name
                );
            }
            let _ = writeln!(
                s,
                "\n| # | Id | Bin | Dev | Partition | Fichier flash | Début/taille bloc | Blocs | Attr | MàJ |\n|---|---|---|---|---|---|---|---|---|---|"
            );
            for (i, e) in pit.entries.iter().enumerate() {
                let _ = writeln!(
                    s,
                    "| {i} | {} | {} | {} ({}) | {} | {} | {} | {} | {} | {} |",
                    e.identifier,
                    e.binary_type_name(),
                    e.device_type_name(),
                    e.device_type,
                    cell(&e.partition_name),
                    cell(&e.flash_filename),
                    e.block_size_or_offset,
                    e.block_count,
                    e.attributes,
                    e.update_attributes
                );
            }
        } else if let Some(e) = &o.pit_error {
            let _ = writeln!(s, "\n### PIT\n\nErreur de parsing : {e}");
        }
    }

    if let Some(m) = &r.mtp {
        let _ = writeln!(s, "## MTP GetDeviceInfo ({})\n", m.device.usb_id());
        match &m.probe.info {
            Some(i) => {
                let _ = writeln!(s, "| Champ | Valeur |\n|---|---|");
                for (k, v) in [
                    ("Manufacturer", i.manufacturer.clone()),
                    ("Model", i.model.clone()),
                    ("DeviceVersion", i.device_version.clone()),
                    ("SerialNumber", i.serial_number.clone()),
                    ("StandardVersion", i.standard_version.to_string()),
                    ("VendorExtensionID", format!("0x{:08x}", i.vendor_extension_id)),
                    ("VendorExtensionDesc", i.vendor_extension_desc.clone()),
                    ("FunctionalMode", format!("0x{:04x}", i.functional_mode)),
                ] {
                    let _ = writeln!(s, "| {k} | {} |", cell(&v));
                }
                let hex = |v: &[u16]| v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(" ");
                let _ = writeln!(s, "\n- Opérations : `{}`", hex(&i.operations_supported));
                let _ = writeln!(s, "- Événements : `{}`", hex(&i.events_supported));
                let _ = writeln!(s, "- Propriétés : `{}`", hex(&i.device_properties_supported));
                let _ = writeln!(s, "- Formats lus : `{}`", hex(&i.playback_formats));
            }
            None => {
                let _ = writeln!(s, "Échec : {}", m.probe.error.as_deref().unwrap_or("?"));
            }
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "\n## Commandes envoyées à l'appareil\n");
    if r.commands_sent.is_empty() {
        let _ = writeln!(s, "_Aucune (énumération USB passive uniquement)._");
    }
    for c in &r.commands_sent {
        let _ = writeln!(s, "1. {c}");
    }
    s
}
