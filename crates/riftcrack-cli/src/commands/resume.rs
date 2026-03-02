use anyhow::Result;
use orchestrator::{AttackPlan, Orchestrator, SessionManager, TunerConfig};
use std::path::PathBuf;

use crate::display::{progress::ProgressUI, table::print_result};

#[derive(Debug, clap::Args)]
pub struct ResumeArgs {
    /// Session ID to resume
    pub session_id: String,

    /// Sessions directory
    #[arg(long, default_value = "/tmp/riftcrack_sessions")]
    pub sessions_dir: PathBuf,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

pub async fn run(args: ResumeArgs) -> Result<()> {
    let manager = SessionManager::new(&args.sessions_dir);
    let state = manager.restore(&args.session_id)?;

    let tuner = TunerConfig::detect();

    // Reconstituir el plan desde el estado guardado
    let archive_info = shared::types::ArchiveInfo {
        path:         state.archive_path.clone(),
        hash_string:  state.hash_string.clone(),
        hashcat_mode: state.hashcat_mode,
        format:       shared::types::ArchiveFormat::Zip,
        file_count:   0,
    };

    let attack_mode = match state.attack_mode {
        0 => orchestrator::AttackMode::Bruteforce {
            charset: "all".into(),
            min_len: 1,
            max_len: 8,
        },
        1 => orchestrator::AttackMode::Wordlist {
            wordlist_path: String::new(),
        },
        _ => orchestrator::AttackMode::Bruteforce {
            charset: "all".into(),
            min_len: 1,
            max_len: 8,
        },
    };

    let plan = AttackPlan::new(archive_info.clone(), attack_mode);
    let progress = ProgressUI::new();
    let pb = progress.add_bar(plan.keyspace_size());
    pb.set_position(state.tested_global as u64);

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
        crate::display::table::print_result(&archive_info, &result);
    }

    Ok(())
}
