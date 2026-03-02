use anyhow::Result;
use orchestrator::SessionManager;
use std::path::PathBuf;

use crate::display::table::print_sessions;

#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    /// Sessions directory
    #[arg(long, default_value = "/tmp/riftcrack_sessions")]
    pub sessions_dir: PathBuf,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

pub async fn run(args: StatusArgs) -> Result<()> {
    let manager = SessionManager::new(&args.sessions_dir);
    let sessions = manager.list_sessions()?;

    if args.json {
        let mut states = Vec::new();
        for id in &sessions {
            if let Ok(state) = manager.restore(id) {
                states.push(state);
            }
        }
        println!("{}", serde_json::to_string_pretty(&states)?);
    } else {
        print_sessions(&sessions);
    }

    Ok(())
}
