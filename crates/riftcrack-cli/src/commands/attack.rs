use anyhow::Result;
use archive_inspector::inspect_archive;
use orchestrator::{AttackMode, AttackPlan, Orchestrator, TunerConfig};
use std::path::PathBuf;

use crate::display::{progress::ProgressUI, table::print_result};

#[derive(Debug, clap::Args)]
pub struct AttackArgs {
    /// Archive file to crack (.zip, .rar, .7z)
    #[arg(short, long)]
    pub file: PathBuf,

    /// Attack mode: bruteforce | wordlist | hybrid | smartmask | knownplaintext
    #[arg(short, long, default_value = "bruteforce")]
    pub mode: String,

    /// Wordlist file (for wordlist/hybrid modes)
    #[arg(short, long)]
    pub wordlist: Option<PathBuf>,

    /// Mask string e.g. ?l?l?d?d (for smartmask mode)
    #[arg(long)]
    pub mask: Option<String>,

    /// Minimum password length (bruteforce)
    #[arg(long, default_value_t = 1)]
    pub min_len: u8,

    /// Maximum password length (bruteforce)
    #[arg(long, default_value_t = 8)]
    pub max_len: u8,

    /// Charset: lower | upper | digits | special | all
    #[arg(long, default_value = "lower")]
    pub charset: String,

    /// Enable GPU via hashcat FFI
    #[arg(long)]
    pub gpu: bool,

    /// Sessions directory
    #[arg(long, default_value = "/tmp/riftcrack_sessions")]
    pub sessions_dir: PathBuf,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

pub async fn run(args: AttackArgs) -> Result<()> {
    let archive = inspect_archive(&args.file)
        .map_err(|e| anyhow::anyhow!("Parsing archivo: {}", e))?;

    let tuner = TunerConfig::detect();
    let mode = parse_mode(&args.mode, &args)?;
    let plan = AttackPlan::new(archive.clone(), mode);

    let progress = ProgressUI::new();
    let pb = progress.add_bar(plan.keyspace_size());

    let orchestrator = Orchestrator::local(args.sessions_dir.clone(), tuner);
    let result = orchestrator
        .run_with_progress(plan, |tested, _total| {
            pb.set_position(tested);
        })
        .await?;

    pb.finish_and_clear();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_result(&archive, &result);
    }

    Ok(())
}

fn parse_mode(mode: &str, args: &AttackArgs) -> Result<AttackMode> {
    Ok(match mode {
        "bruteforce" => AttackMode::Bruteforce {
            charset: args.charset.clone(),
            min_len: args.min_len,
            max_len: args.max_len,
        },
        "wordlist" => {
            let wl = args
                .wordlist
                .clone()
                .ok_or_else(|| anyhow::anyhow!("--wordlist requerido para modo wordlist"))?;
            AttackMode::Wordlist {
                wordlist_path: wl.to_string_lossy().into_owned(),
            }
        }
        "hybrid" => {
            let wl = args
                .wordlist
                .clone()
                .ok_or_else(|| anyhow::anyhow!("--wordlist requerido para modo hybrid"))?;
            AttackMode::Hybrid {
                wordlist_path: wl.to_string_lossy().into_owned(),
            }
        }
        "smartmask" => {
            let mask = args
                .mask
                .clone()
                .ok_or_else(|| anyhow::anyhow!("--mask requerido para modo smartmask"))?;
            AttackMode::SmartMask { mask }
        }
        "knownplaintext" => AttackMode::KnownPlaintext {
            plaintext_hex: String::new(),
        },
        other => anyhow::bail!("Modo desconocido: {}", other),
    })
}
