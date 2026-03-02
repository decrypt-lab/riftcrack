use clap::Parser;
use tracing_subscriber::{fmt, EnvFilter};
use worker::grpc_server::WorkerServer;

/// Argumentos del worker standalone.
#[derive(Parser, Debug)]
#[command(name = "riftcrack-worker", about = "Worker distribuido RiftCrack")]
struct Args {
    /// Dirección en la que escuchar el servidor gRPC
    #[arg(long, default_value = "0.0.0.0:7788")]
    listen: String,

    /// URL del servidor NATS
    #[arg(long, default_value = "nats://127.0.0.1:4222")]
    nats: String,

    /// Nivel de log (trace/debug/info/warn/error)
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Inicializar tracing con nivel configurable
    tracing_subscriber::registry()
        .with(EnvFilter::new(&args.log_level))
        .with(fmt::layer().compact())
        .init();

    tracing::info!(
        listen = %args.listen,
        nats   = %args.nats,
        "Iniciando riftcrack-worker"
    );

    WorkerServer::run(&args.listen, &args.nats).await
}
