mod commands;
mod display;

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use tracing_subscriber::{fmt, EnvFilter};

#[global_allocator]
static ALLOC: MiMalloc = MiMalloc;

/// RiftCrack — recuperador de contraseñas distribuido de alto rendimiento.
#[derive(Parser, Debug)]
#[command(
    name    = "riftcrack",
    version = env!("CARGO_PKG_VERSION"),
    about   = "Recuperador de contraseñas para archivos ZIP, RAR y 7z"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Nivel de log: trace | debug | info | warn | error
    #[arg(global = true, long, default_value = "info", env = "RIFT_LOG")]
    log_level: String,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Inicia un ataque local o distribuido sobre un archivo
    Attack(commands::attack::AttackArgs),

    /// Reanuda una sesión interrumpida
    Resume(commands::resume::ResumeArgs),

    /// Muestra el estado de sesiones guardadas
    Status(commands::status::StatusArgs),

    /// Distribuye el trabajo a workers remotos vía NATS
    Distribute(commands::distribute::DistributeArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Inicializar tracing con filtro de entorno
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(&cli.log_level)),
        )
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Commands::Attack(args)     => commands::attack::run(args).await?,
        Commands::Resume(args)     => commands::resume::run(args).await?,
        Commands::Status(args)     => commands::status::run(args).await?,
        Commands::Distribute(args) => commands::distribute::run(args).await?,
    }

    Ok(())
}
