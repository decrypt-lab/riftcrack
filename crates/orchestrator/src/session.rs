use checkpoint::{load_checkpoint, CheckpointWriter, SessionState};
use shared::types::ArchiveInfo;
use std::{path::Path, sync::Arc};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Gestiona el ciclo de vida de sesiones: crear, guardar y restaurar.
pub struct SessionManager {
    session_dir: std::path::PathBuf,
}

impl SessionManager {
    pub fn new(session_dir: &Path) -> Self {
        Self {
            session_dir: session_dir.to_path_buf(),
        }
    }

    /// Crea una nueva sesión y retorna su ID y el estado inicial.
    pub fn create(
        &self,
        archive: &ArchiveInfo,
        attack_mode: u8,
        total_keyspace: u128,
    ) -> (String, SessionState) {
        let session_id = Uuid::new_v4().to_string();
        let now = unix_now();

        let state = SessionState {
            session_id:      session_id.clone(),
            archive_path:    archive.path.clone(),
            hash_string:     archive.hash_string.clone(),
            hashcat_mode:    archive.hashcat_mode,
            attack_mode,
            total_keyspace,
            tested_global:   0,
            found:           false,
            password:        String::new(),
            chunks_pending:  vec![],
            chunks_done:     vec![],
            created_at_unix: now,
            saved_at_unix:   now,
        };

        (session_id, state)
    }

    /// Restaura una sesión existente desde el checkpoint.
    pub fn restore(&self, session_id: &str) -> anyhow::Result<SessionState> {
        let dir = self.session_dir.join(session_id);
        load_checkpoint(&dir).map_err(|e| anyhow::anyhow!("Resume falló: {}", e))
    }

    /// Lanza el writer de checkpoint en background.
    pub fn spawn_checkpoint_writer(
        &self,
        session_id: &str,
        state: Arc<RwLock<SessionState>>,
    ) -> tokio::task::JoinHandle<()> {
        let dir = self.session_dir.join(session_id);
        CheckpointWriter::spawn(dir, state)
    }

    /// Lista todas las sesiones guardadas en el directorio.
    pub fn list_sessions(&self) -> anyhow::Result<Vec<String>> {
        let entries = std::fs::read_dir(&self.session_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        Ok(entries)
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
