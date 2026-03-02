use serde::{Deserialize, Serialize};

/// Modo de ataque para un chunk de trabajo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AttackMode {
    KnownPlaintext  = 0,
    SmartMask       = 1,
    DistBruteforce  = 2,
    Hybrid          = 3,
}

impl Default for AttackMode {
    fn default() -> Self {
        Self::Hybrid
    }
}

impl std::fmt::Display for AttackMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KnownPlaintext => write!(f, "known-plaintext"),
            Self::SmartMask      => write!(f, "smart-mask"),
            Self::DistBruteforce => write!(f, "brute"),
            Self::Hybrid         => write!(f, "hybrid"),
        }
    }
}

/// Unidad de trabajo asignada a un worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkChunk {
    pub chunk_id:      String,
    pub session_id:    String,
    pub range_start:   u64,
    pub range_end:     u64,
    pub mode:          AttackMode,
    pub mask:          String,
    pub wordlist_url:  String,
    pub archive_hash:  Vec<u8>,
    pub hashcat_mode:  u32,
}

/// Resultado de procesar un WorkChunk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrackResult {
    pub chunk_id:     String,
    pub session_id:   String,
    pub found:        bool,
    pub password:     String,
    pub tested:       u64,
    pub elapsed_secs: f64,
    pub mhs:          f64,
}

/// Actualización de progreso enviada por un worker durante el cracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressUpdate {
    pub session_id:   String,
    pub node_id:      String,
    pub tested:       u64,
    pub mhs:          f64,
    pub eta_secs:     f64,
    pub current_word: String,
}

/// Información sobre un nodo worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id:    String,
    pub address:    String,
    pub cpu_cores:  u32,
    pub gpu_vram_mb: u64,
    pub gpu_name:   String,
    pub has_aes_ni: bool,
    pub has_avx2:   bool,
    pub engine:     String,
}

/// Resultado agregado de una sesión completa.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionResult {
    pub session_id:   String,
    pub found:        bool,
    pub password:     Option<String>,
    pub tested_total: u64,
    pub elapsed_secs: f64,
    pub avg_mhs:      f64,
}

/// Estado actual de un nodo (respuesta a GetStatus).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub is_cracking:   bool,
    pub tested:        u64,
    pub mhs:           f64,
    pub progress_pct:  f64,
    pub current_chunk: String,
}

/// Información extraída de un archivo cifrado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub path:          String,
    pub format:        ArchiveFormat,
    pub hash_string:   String,
    pub hashcat_mode:  u32,
    pub file_name:     String,
}

/// Formato del archivo analizado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveFormat {
    ZipCrypto,
    ZipAes128,
    ZipAes256,
    Rar3,
    Rar5,
    SevenZ,
}

impl std::fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZipCrypto => write!(f, "ZIP (ZipCrypto)"),
            Self::ZipAes128 => write!(f, "ZIP (WinZip AES-128)"),
            Self::ZipAes256 => write!(f, "ZIP (WinZip AES-256)"),
            Self::Rar3      => write!(f, "RAR3"),
            Self::Rar5      => write!(f, "RAR5"),
            Self::SevenZ    => write!(f, "7z"),
        }
    }
}
