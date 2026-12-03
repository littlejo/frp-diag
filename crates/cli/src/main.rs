//! frp-diag — reconnaissance en lecture seule d'appareils Samsung.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use frp_detect::DeviceMode;
use frp_diag_core::{OdinSection, Report, render_markdown};
use frp_odin::packet::{DEFAULT_PROTOCOL_VERSION, Request};
use frp_odin::{ProbeOptions, probe};
use frp_transport::{Recorder, ReplayTransport, UsbBulkTransport};

#[derive(Parser)]
#[command(
    name = "frp-diag",
    version,
    about = "Diagnostic USB en lecture seule pour appareils Samsung (aucune écriture, aucun flash)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Liste les appareils USB pertinents (lecture passive des descripteurs, rien n'est envoyé).
    List {
        /// Affiche aussi les appareils non pertinents.
        #[arg(long)]
        all: bool,
        /// Sortie JSON (réutilisable comme fixture de test).
        #[arg(long)]
        json: bool,
    },
    /// Rapport passif (énumération USB seule) en JSON + Markdown.
    Report {
        #[command(flatten)]
        out: OutArgs,
    },
    /// Interroge un appareil en mode Download via Odin (lecture seule).
    Probe {
        /// Appareil cible « BUS:ADRESSE » (obligatoire si plusieurs candidats).
        #[arg(long)]
        device: Option<String>,
        #[command(flatten)]
        opts: ProbeArgs,
        /// Ne pas demander de confirmation.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        out: OutArgs,
    },
    /// Rejoue un transcript enregistré (aucun appareil nécessaire).
    Replay {
        transcript: PathBuf,
        #[command(flatten)]
        opts: ProbeArgs,
    },
    /// Analyse un fichier PIT hors ligne.
    ParsePit {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Clone)]
struct ProbeArgs {
    /// EXPÉRIMENTAL : envoie DVIF avant le handshake (samsung-docs uniquement).
    #[arg(long)]
    dvif: bool,
    /// EXPÉRIMENTAL : dump devinfo 0x69 (samsung-docs uniquement).
    #[arg(long)]
    devinfo: bool,
    /// Ne pas lire la PIT.
    #[arg(long)]
    no_pit: bool,
    /// Version de protocole annoncée dans BeginSession.
    #[arg(long, default_value_t = DEFAULT_PROTOCOL_VERSION)]
    protocol_version: u32,
}

impl ProbeArgs {
    fn to_options(&self) -> ProbeOptions {
        ProbeOptions {
            protocol_version: self.protocol_version,
            dvif: self.dvif,
            devinfo: self.devinfo,
            pit: !self.no_pit,
        }
    }
}

#[derive(Args, Clone)]
struct OutArgs {
    /// Répertoire de sortie (défaut : reports/<horodatage>).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Masque les identifiants uniques dans les rapports.
    #[arg(long)]
    redact: bool,
}

impl OutArgs {
    fn dir(&self) -> PathBuf {
        self.out
            .clone()
            .unwrap_or_else(|| PathBuf::from("reports").join(frp_diag_core::utc_now().replace(':', "-")))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::List { all, json } => cmd_list(all, json),
        Cmd::Report { out } => cmd_report(&out),
        Cmd::Probe { device, opts, yes, out } => cmd_probe(device.as_deref(), &opts, yes, &out),
        Cmd::Replay { transcript, opts } => cmd_replay(&transcript, &opts),
        Cmd::ParsePit { file, json } => cmd_parse_pit(&file, json),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

type Res = Result<(), Box<dyn std::error::Error>>;

fn cmd_list(all: bool, json: bool) -> Res {
    let found = frp_detect::scan(all)?;
    if json {
        let v: Vec<_> = found.iter().map(|(_, d)| d).collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    if found.is_empty() {
        println!("Aucun appareil pertinent. Essayer `frp-diag list --all`.");
    }
    for (_, d) in &found {
        let dev = &d.device;
        println!(
            "{}:{:<3} {}  {:<14} {:<7} {} / {}",
            dev.bus,
            dev.address,
            dev.usb_id(),
            format!("{:?}", d.mode),
            format!("{:?}", d.confidence),
            dev.manufacturer.as_deref().unwrap_or("?"),
            dev.product.as_deref().unwrap_or("?"),
        );
        for i in &dev.interfaces {
            println!(
                "    if{} {:02x}/{:02x}/{:02x} {:?} {}",
                i.number,
                i.class,
                i.subclass,
                i.protocol,
                frp_detect::classify_interface(i),
                i.name.as_deref().unwrap_or("")
            );
        }
        for why in &d.rationale {
            println!("    → {why}");
        }
    }
    Ok(())
}

fn write_report(mut report: Report, dir: &Path, redact: bool, extra: &[(&str, &[u8])]) -> Res {
    if redact {
        report.redact();
    }
    fs::create_dir_all(dir)?;
    fs::write(dir.join("report.json"), serde_json::to_string_pretty(&report)?)?;
    fs::write(dir.join("report.md"), render_markdown(&report))?;
    for (name, data) in extra {
        fs::write(dir.join(name), data)?;
    }
    println!("\nRapport écrit dans {}", dir.display());
    for f in &report.findings {
        println!("  [{:?}] {}", f.certainty, f.text);
    }
    Ok(())
}

fn cmd_report(out: &OutArgs) -> Res {
    let devices = frp_detect::scan(false)?.into_iter().map(|(_, d)| d).collect();
    write_report(Report::new(devices, None), &out.dir(), out.redact, &[])
}

fn planned_commands(o: &ProbeOptions) -> Vec<String> {
    let mut v = Vec::new();
    if o.dvif {
        v.push("\"DVIF\" (texte, EXPÉRIMENTAL)".into());
    }
    v.push("\"ODIN\" → attend \"LOKE\"".into());
    let fmt = |r: Request| {
        let (t, c) = r.type_and_command();
        format!("0x{t:02x}/0x{c:02x} {}", r.name())
    };
    v.push(
        fmt(Request::BeginSession {
            protocol_version: o.protocol_version,
        }) + &format!(" (version {})", o.protocol_version),
    );
    if o.pit {
        v.push(fmt(Request::PitDumpRequest));
        v.push(fmt(Request::PitDumpBlock(0)) + " × n");
        v.push(fmt(Request::PitDumpEnd));
    }
    if o.devinfo {
        v.push(fmt(Request::DevInfoRequest) + " (EXPÉRIMENTAL)");
        v.push(fmt(Request::DevInfoBlock(0)) + " × n (EXPÉRIMENTAL)");
        v.push(fmt(Request::DevInfoEnd) + " (EXPÉRIMENTAL)");
    }
    v.push(fmt(Request::EndSession) + " (sans redémarrage)");
    v
}

fn confirm() -> io::Result<bool> {
    print!("Continuer ? [o/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "o" | "oui" | "y" | "yes"))
}

fn cmd_probe(device: Option<&str>, args: &ProbeArgs, yes: bool, out: &OutArgs) -> Res {
    let found = frp_detect::scan(false)?;
    let all_detections: Vec<_> = found.iter().map(|(_, d)| d.clone()).collect();
    let mut candidates: Vec<_> = found
        .into_iter()
        .filter(|(_, d)| match device {
            Some(sel) => format!("{}:{}", d.device.bus, d.device.address) == sel,
            None => d.mode == DeviceMode::OdinDownload,
        })
        .collect();
    let (info, detection) = match candidates.len() {
        0 => {
            return Err(match device {
                Some(sel) => format!("aucun appareil {sel}").into(),
                None => "aucun appareil en mode Download détecté (voir `frp-diag list`, docs/linux-setup.md)".into(),
            });
        }
        1 => candidates.remove(0),
        _ => return Err("plusieurs appareils candidats : préciser --device BUS:ADRESSE".into()),
    };
    if detection.mode != DeviceMode::OdinDownload {
        return Err(format!(
            "{} n'est pas en mode Download ({:?}) : refus d'envoyer des commandes Odin",
            detection.device.usb_id(),
            detection.mode
        )
        .into());
    }

    let opts = args.to_options();
    println!(
        "Appareil : {} (bus {} adresse {})",
        detection.device.usb_id(),
        detection.device.bus,
        detection.device.address
    );
    println!("Commandes qui seront envoyées (lecture seule, aucune écriture en mémoire flash) :");
    for (i, c) in planned_commands(&opts).iter().enumerate() {
        println!("  {}. {c}", i + 1);
    }
    if !yes && !confirm()? {
        println!("Annulé, rien n'a été envoyé.");
        return Ok(());
    }

    let usb = UsbBulkTransport::open(&info)?;
    println!(
        "Interface {} ouverte (IN 0x{:02x}, OUT 0x{:02x})",
        usb.interface_number, usb.ep_in_addr, usb.ep_out_addr
    );
    let mut rec = Recorder::new(usb);
    let result = probe(&mut rec, &opts);
    rec.transcript.comment = Some(format!(
        "{} {} — options dvif={} devinfo={} pit={} proto={}",
        frp_diag_core::utc_now(),
        detection.device.usb_id(),
        opts.dvif,
        opts.devinfo,
        opts.pit,
        opts.protocol_version
    ));
    let transcript = serde_json::to_vec_pretty(&rec.transcript)?;
    drop(rec); // libère l'interface et rattache le pilote noyau

    for s in &result.steps {
        println!("  {} {} — {}", if s.ok { "✔" } else { "✘" }, s.step, s.detail);
    }
    if result.session_closed {
        println!("\nL'appareil reste en mode Download. Pour en sortir : Vol− + Power ~7 s.");
    }

    let dir = out.dir();
    let odin = build_odin_section(detection.device.clone(), result, dir.join("pit.bin"));
    let mut extra: Vec<(&str, &[u8])> = vec![];
    let pit_raw = odin.probe.pit_raw.clone();
    if let Some(p) = &pit_raw {
        extra.push(("pit.bin", p));
    }
    // Le transcript contient les octets bruts (n° de série inclus) : non écrit en mode --redact.
    if !out.redact {
        extra.push(("transcript.json", &transcript));
    }
    write_report(Report::new(all_detections, Some(odin)), &dir, out.redact, &extra)
}

fn build_odin_section(
    device: frp_detect::UsbDeviceSnapshot,
    probe: frp_odin::ProbeResult,
    pit_path: PathBuf,
) -> OdinSection {
    let (pit, pit_error) = match &probe.pit_raw {
        Some(raw) => match frp_pit::parse(raw) {
            Ok(p) => (Some(p), None),
            Err(e) => (None, Some(e.to_string())),
        },
        None => (None, None),
    };
    let pit_file = probe.pit_raw.as_ref().map(|_| pit_path.display().to_string());
    OdinSection {
        device,
        probe,
        pit,
        pit_error,
        pit_file,
    }
}

fn cmd_replay(path: &Path, args: &ProbeArgs) -> Res {
    let mut t = ReplayTransport::from_json(&fs::read_to_string(path)?)?;
    let result = probe(&mut t, &args.to_options());
    for s in &result.steps {
        println!("{} {} — {}", if s.ok { "✔" } else { "✘" }, s.step, s.detail);
    }
    if !t.is_finished() {
        println!("(transcript non entièrement consommé : options différentes de l'enregistrement ?)");
    }
    if let Some(raw) = &result.pit_raw {
        match frp_pit::parse(raw) {
            Ok(p) => println!("PIT : {} partitions, projet {}", p.entry_count, p.project_name),
            Err(e) => println!("PIT invalide : {e}"),
        }
    }
    Ok(())
}

fn cmd_parse_pit(file: &Path, json: bool) -> Res {
    let pit = frp_pit::parse(&fs::read(file)?)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&pit)?);
        return Ok(());
    }
    println!(
        "GANG {}  projet {}  {} entrées  {} octets",
        pit.gang_name, pit.project_name, pit.entry_count, pit.total_len
    );
    if let Some(s) = &pit.signer {
        println!(
            "Signataire : modèle {}  version {}  kill switch {}",
            s.model_name, s.version_name, s.kill_switch_magic
        );
    }
    println!(
        "{:>4} {:>4} {:3} {:<9} {:<20} {:<24} {:>10} {:>10}",
        "#", "id", "bin", "dev", "partition", "fichier", "début/bs", "blocs"
    );
    for (i, e) in pit.entries.iter().enumerate() {
        println!(
            "{:>4} {:>4} {:3} {:<9} {:<20} {:<24} {:>10} {:>10}",
            i,
            e.identifier,
            e.binary_type_name(),
            e.device_type_name(),
            e.partition_name,
            e.flash_filename,
            e.block_size_or_offset,
            e.block_count
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_lists_only_read_only_commands() {
        let all = ProbeOptions {
            dvif: true,
            devinfo: true,
            ..Default::default()
        };
        let plan = planned_commands(&all).join("\n");
        for forbidden in ["0x64/0x07", "0x65/0x00", "0x66", "0x67/0x01", "PROMPT", "SECCMD"] {
            assert!(!plan.contains(forbidden), "{forbidden} ne doit jamais être planifié");
        }
        assert!(plan.contains("0x67/0x00 EndSession"));
    }
}
