pub mod keyspace;
pub mod scheduler;
pub mod session;
pub mod tuner;

pub use scheduler::attack_plan::{AttackMode, AttackPlan};
pub use session::SessionManager;
pub use tuner::config::TunerConfig;

use shared::types::{ArchiveInfo, SessionResult, WorkChunk};
use std::path::{Path, PathBuf};
use tracing::info;

/// Orquestador principal: coordina el ataque local o distribuido.
pub struct Orchestrator {
    plan:         AttackPlan,
    session_dir:  PathBuf,
    remote_nodes: Vec<String>,
}

impl Orchestrator {
    /// Crea un orquestador local (sin distribución a nodos remotos).
    pub async fn local(plan: AttackPlan, session_dir: &Path) -> anyhow::Result<Self> {
        tokio::fs::create_dir_all(session_dir).await?;
        Ok(Self {
            plan,
            session_dir: session_dir.to_path_buf(),
            remote_nodes: vec![],
        })
    }

    /// Crea un orquestador distribuido con nodos remotos.
    pub async fn distributed(
        plan: AttackPlan,
        nodes: Vec<String>,
        session_dir: &Path,
    ) -> anyhow::Result<Self> {
        tokio::fs::create_dir_all(session_dir).await?;
        info!(nodes = nodes.len(), "Orquestador distribuido iniciado");
        Ok(Self {
            plan,
            session_dir: session_dir.to_path_buf(),
            remote_nodes: nodes,
        })
    }

    /// Ejecuta el ataque y devuelve el resultado final.
    /// Si `json_output` es true, emite progreso en ndjson por stdout.
    pub async fn run_with_progress(self, json_output: bool) -> anyhow::Result<SessionResult> {
        let session_id = uuid::Uuid::new_v4().to_string();
        info!(session_id, mode = %self.plan.mode, "Iniciando sesión");

        // Generar chunks del keyspace
        let chunks = self.plan.generate_chunks(&session_id);
        info!(chunks = chunks.len(), "Keyspace dividido en chunks");

        // Ejecutar localmente (distribuido requiere NATS activo)
        if self.remote_nodes.is_empty() {
            self.run_local(&session_id, chunks, json_output).await
        } else {
            self.run_distributed(&session_id, chunks, json_output).await
        }
    }

    async fn run_local(
        &self,
        session_id: &str,
        chunks: Vec<WorkChunk>,
        json_output: bool,
    ) -> anyhow::Result<SessionResult> {
        use worker::engine::selector::select_engine;
        use worker::modes::{
            dist_bruteforce::DistBruteforce,
            hybrid::HybridMode,
            smart_mask::SmartMaskMode,
        };

        let start = std::time::Instant::now();
        let mut tested_total = 0u64;
        let crc32 = extract_crc32_from_plan(&self.plan);

        for (i, chunk) in chunks.iter().enumerate() {
            let engine = select_engine(false, crc32);

            let result = match self.plan.mode {
                AttackMode::DistBruteforce => DistBruteforce::new(engine.as_ref()).attack(chunk),
                AttackMode::SmartMask      => SmartMaskMode::new(engine.as_ref()).attack(chunk),
                AttackMode::Hybrid | _     => HybridMode::new(engine.as_ref()).attack(chunk),
            };

            tested_total += result.tested;

            if json_output {
                let progress_pct = (i + 1) as f64 / chunks.len() as f64 * 100.0;
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "progress",
                        "chunk": i + 1,
                        "total_chunks": chunks.len(),
                        "progress_pct": progress_pct,
                        "tested": tested_total,
                    })
                );
            }

            if result.found {
                let elapsed = start.elapsed().as_secs_f64();
                return Ok(SessionResult {
                    session_id: session_id.to_string(),
                    found:      true,
                    password:   Some(result.password),
                    tested_total,
                    elapsed_secs: elapsed,
                    avg_mhs: tested_total as f64 / elapsed / 1_000_000.0,
                });
            }
        }

        let elapsed = start.elapsed().as_secs_f64();
        Ok(SessionResult {
            session_id: session_id.to_string(),
            found:      false,
            password:   None,
            tested_total,
            elapsed_secs: elapsed,
            avg_mhs: tested_total as f64 / elapsed / 1_000_000.0,
        })
    }

    async fn run_distributed(
        &self,
        session_id: &str,
        chunks: Vec<WorkChunk>,
        _json_output: bool,
    ) -> anyhow::Result<SessionResult> {
        // Requiere NATS activo; publicar chunks y esperar resultados
        use distributor::ChunkProducer;

        let producer = ChunkProducer::connect("nats://127.0.0.1:4222").await?;
        for chunk in &chunks {
            producer.publish_chunk(chunk).await?;
        }

        // Por simplicidad, retornar no encontrado hasta implementar el consumer loop
        Ok(SessionResult {
            session_id:  session_id.to_string(),
            found:       false,
            password:    None,
            tested_total: 0,
            elapsed_secs: 0.0,
            avg_mhs:     0.0,
        })
    }
}

fn extract_crc32_from_plan(plan: &AttackPlan) -> u32 {
    // El CRC32 se extrae del hash_string de la ArchiveInfo para ZipCrypto
    0 // simplificado; en producción parseamos el hash_string
}
