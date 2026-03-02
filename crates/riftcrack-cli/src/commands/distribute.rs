use anyhow::Result;
use std::path::PathBuf;

#[derive(Debug, clap::Args)]
pub struct DistributeArgs {
    /// Archive file to crack
    #[arg(short, long)]
    pub file: PathBuf,

    /// NATS server URL
    #[arg(long, default_value = "nats://localhost:4222")]
    pub nats: String,

    /// Attack mode: bruteforce | wordlist | hybrid | smartmask
    #[arg(short, long, default_value = "bruteforce")]
    pub mode: String,

    /// Wordlist (for wordlist/hybrid modes)
    #[arg(short, long)]
    pub wordlist: Option<PathBuf>,

    /// Mask (for smartmask)
    #[arg(long)]
    pub mask: Option<String>,

    /// Charset: lower | upper | digits | special | all
    #[arg(long, default_value = "lower")]
    pub charset: String,

    /// Min length (bruteforce)
    #[arg(long, default_value_t = 1)]
    pub min_len: u8,

    /// Max length (bruteforce)
    #[arg(long, default_value_t = 8)]
    pub max_len: u8,

    /// Sessions directory
    #[arg(long, default_value = "/tmp/riftcrack_sessions")]
    pub sessions_dir: PathBuf,
}

pub async fn run(args: DistributeArgs) -> Result<()> {
    use archive_inspector::inspect_archive;
    use distributor::{ChunkProducer, NodeRegistry};
    use orchestrator::{AttackMode, AttackPlan, TunerConfig};

    let archive = inspect_archive(&args.file)?;
    let tuner = TunerConfig::detect();

    let mode = match args.mode.as_str() {
        "wordlist" => AttackMode::Wordlist {
            wordlist_path: args
                .wordlist
                .ok_or_else(|| anyhow::anyhow!("--wordlist requerido"))?
                .to_string_lossy()
                .into_owned(),
        },
        "hybrid" => AttackMode::Hybrid {
            wordlist_path: args
                .wordlist
                .ok_or_else(|| anyhow::anyhow!("--wordlist requerido"))?
                .to_string_lossy()
                .into_owned(),
        },
        "smartmask" => AttackMode::SmartMask {
            mask: args
                .mask
                .ok_or_else(|| anyhow::anyhow!("--mask requerido"))?,
        },
        _ => AttackMode::Bruteforce {
            charset: args.charset,
            min_len: args.min_len,
            max_len: args.max_len,
        },
    };

    let plan = AttackPlan::new(archive.clone(), mode);
    let chunks = plan.generate_chunks(tuner.batch_size);

    let producer = ChunkProducer::connect(&args.nats).await?;
    let registry = NodeRegistry::connect(&args.nats).await?;

    let nodes = registry.list_nodes().await?;
    tracing::info!("Nodos activos: {}", nodes.len());
    tracing::info!("Publicando {} chunks…", chunks.len());

    for chunk in chunks {
        producer.publish_chunk(&chunk).await?;
    }

    tracing::info!("Chunks publicados. Los workers procesarán en paralelo.");
    println!("Distribuido: {} chunks enviados a {} nodos.", plan.generate_chunks(tuner.batch_size).len(), nodes.len());

    Ok(())
}
