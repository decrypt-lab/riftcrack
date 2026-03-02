use shared::types::{AttackMode, CrackResult, WorkChunk};
use tonic::{transport::Server, Request, Response, Status};
use tracing::info;

use crate::engine::selector::select_engine;
use crate::modes::{
    dist_bruteforce::DistBruteforce,
    hybrid::HybridMode,
    known_plaintext::KnownPlaintextMode,
    smart_mask::SmartMaskMode,
};

// Tipos gRPC generados desde shared/src/proto/rift.proto
use shared::proto::{
    rift_worker_server::{RiftWorker, RiftWorkerServer},
    NodeInfo, NodeStatus, ProgressUpdate, RegisterResponse, StatusRequest, StopRequest,
    StopResponse, WorkChunk as ProtoChunk,
};

/// Servidor gRPC del worker: implementa el servicio `RiftWorker`.
pub struct WorkerServer {
    nats_url: String,
}

#[tonic::async_trait]
impl RiftWorker for WorkerServer {
    type AttackStream =
        tokio_stream::wrappers::ReceiverStream<Result<ProgressUpdate, Status>>;

    async fn register(
        &self,
        request: Request<NodeInfo>,
    ) -> Result<Response<RegisterResponse>, Status> {
        let info = request.into_inner();
        info!(node_id = %info.node_id, "Nodo registrado vía gRPC");
        Ok(Response::new(RegisterResponse {
            accepted: true,
            message: format!("Bienvenido, nodo {}", info.node_id),
        }))
    }

    async fn attack(
        &self,
        request: Request<ProtoChunk>,
    ) -> Result<Response<Self::AttackStream>, Status> {
        let proto_chunk = request.into_inner();
        let chunk = proto_chunk_to_work_chunk(proto_chunk);

        let (tx, rx) = tokio::sync::mpsc::channel(32);

        tokio::spawn(async move {
            let engine = select_engine(false, 0);
            let result = run_attack(&chunk, engine.as_ref());

            let update = ProgressUpdate {
                session_id:   chunk.session_id.clone(),
                node_id:      "local".to_string(),
                tested:       result.tested,
                mhs:          result.mhs,
                eta_secs:     0.0,
                current_word: if result.found { result.password.clone() } else { String::new() },
            };

            let _ = tx.send(Ok(update)).await;
        });

        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    async fn stop(
        &self,
        request: Request<StopRequest>,
    ) -> Result<Response<StopResponse>, Status> {
        let session_id = request.into_inner().session_id;
        info!(session_id, "Stop recibido");
        Ok(Response::new(StopResponse { ok: true }))
    }

    async fn get_status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<NodeStatus>, Status> {
        Ok(Response::new(NodeStatus {
            is_cracking:   false,
            tested:        0,
            mhs:           0.0,
            progress_pct:  0.0,
            current_chunk: String::new(),
        }))
    }
}

impl WorkerServer {
    /// Lanza el servidor gRPC en la dirección dada.
    pub async fn run(listen: &str, nats_url: &str) -> anyhow::Result<()> {
        let addr = listen
            .parse()
            .map_err(|e| anyhow::anyhow!("Dirección inválida '{}': {}", listen, e))?;

        let server = Self {
            nats_url: nats_url.to_string(),
        };

        info!("Worker gRPC escuchando en {}", addr);

        Server::builder()
            .add_service(RiftWorkerServer::new(server))
            .serve(addr)
            .await
            .map_err(|e| anyhow::anyhow!("gRPC server error: {}", e))
    }
}

fn run_attack(chunk: &WorkChunk, engine: &dyn crate::engine::WorkerEngine) -> CrackResult {
    match chunk.mode {
        AttackMode::DistBruteforce => DistBruteforce::new(engine).attack(chunk),
        AttackMode::SmartMask      => SmartMaskMode::new(engine).attack(chunk),
        AttackMode::Hybrid         => HybridMode::new(engine).attack(chunk),
        AttackMode::KnownPlaintext => KnownPlaintextMode::new(engine, "").attack(chunk),
    }
}

fn proto_chunk_to_work_chunk(p: ProtoChunk) -> WorkChunk {
    WorkChunk {
        chunk_id:     p.chunk_id,
        session_id:   p.session_id,
        range_start:  p.range_start,
        range_end:    p.range_end,
        mode:         match p.mode {
            0 => AttackMode::KnownPlaintext,
            1 => AttackMode::SmartMask,
            2 => AttackMode::DistBruteforce,
            _ => AttackMode::Hybrid,
        },
        mask:         p.mask,
        wordlist_url: p.wordlist_url,
        archive_hash: p.archive_hash,
        hashcat_mode: p.hashcat_mode,
    }
}
