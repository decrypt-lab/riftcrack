use shared::types::{ArchiveInfo, AttackMode as SharedMode, WorkChunk};
use uuid::Uuid;

/// Modo de ataque disponible en el plan.
#[derive(Debug, Clone)]
pub enum AttackMode {
    KnownPlaintext { plaintext_hex: String },
    SmartMask,
    DistBruteforce,
    Hybrid,
}

impl std::fmt::Display for AttackMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KnownPlaintext { .. } => write!(f, "known-plaintext"),
            Self::SmartMask             => write!(f, "smart-mask"),
            Self::DistBruteforce        => write!(f, "brute"),
            Self::Hybrid                => write!(f, "hybrid"),
        }
    }
}

/// Plan completo de un ataque: archivo, modo, configuración de hardware.
pub struct AttackPlan {
    pub archive:      ArchiveInfo,
    pub mode:         AttackMode,
    pub wordlist:     Option<std::path::PathBuf>,
    pub tuner:        crate::tuner::config::TunerConfig,
}

impl AttackPlan {
    pub fn new(
        archive:  ArchiveInfo,
        mode:     AttackMode,
        wordlist: Option<std::path::PathBuf>,
        tuner:    crate::tuner::config::TunerConfig,
    ) -> Self {
        Self { archive, mode, wordlist, tuner }
    }

    /// Divide el keyspace en chunks del tamaño configurado por el tuner.
    pub fn generate_chunks(&self, session_id: &str) -> Vec<WorkChunk> {
        let chunk_size = self.tuner.chunk_size as u64;
        let total = self.tuner.estimated_keyspace;

        let shared_mode = match self.mode {
            AttackMode::KnownPlaintext { .. } => SharedMode::KnownPlaintext,
            AttackMode::SmartMask             => SharedMode::SmartMask,
            AttackMode::DistBruteforce        => SharedMode::DistBruteforce,
            AttackMode::Hybrid                => SharedMode::Hybrid,
        };

        let wordlist_url = self
            .wordlist
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        (0..total)
            .step_by(chunk_size as usize)
            .map(|start| WorkChunk {
                chunk_id:     Uuid::new_v4().to_string(),
                session_id:   session_id.to_string(),
                range_start:  start,
                range_end:    (start + chunk_size).min(total),
                mode:         shared_mode,
                mask:         String::new(),
                wordlist_url: wordlist_url.clone(),
                archive_hash: self.archive.hash_string.as_bytes().to_vec(),
                hashcat_mode: self.archive.hashcat_mode,
            })
            .collect()
    }
}
