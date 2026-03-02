use rkyv::{Archive, Deserialize, Serialize};

/// Estado completo de una sesión de cracking.
/// Serializable con rkyv → layout binario idéntico al de memoria.
#[derive(Archive, Serialize, Deserialize, Debug, Clone)]
#[archive(check_bytes)]
pub struct SessionState {
    pub session_id:      String,
    pub archive_path:    String,
    pub hash_string:     String,
    pub hashcat_mode:    u32,
    /// 0=KnownPlaintext, 1=SmartMask, 2=Brute, 3=Hybrid
    pub attack_mode:     u8,
    pub total_keyspace:  u128,
    pub tested_global:   u64,
    pub found:           bool,
    pub password:        String,
    pub chunks_pending:  Vec<ChunkState>,
    pub chunks_done:     Vec<String>,   // chunk_ids completados
    pub created_at_unix: u64,
    pub saved_at_unix:   u64,
}

/// Estado de un chunk individual dentro de una sesión.
#[derive(Archive, Serialize, Deserialize, Debug, Clone)]
#[archive(check_bytes)]
pub struct ChunkState {
    pub chunk_id:    String,
    pub range_start: u64,
    pub range_end:   u64,
    pub node_id:     String,           // vacío = sin asignar
    pub tested:      u64,
    pub status:      u8,               // ChunkStatus as u8
}

/// Status de un chunk con representación numérica explícita.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkStatus {
    Pending  = 0,
    Assigned = 1,
    Done     = 2,
}

impl From<u8> for ChunkStatus {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Assigned,
            2 => Self::Done,
            _ => Self::Pending,
        }
    }
}
