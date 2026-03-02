use crate::schema::{ArchivedSessionState, SessionState};
use memmap2::Mmap;
use rkyv::{check_archived_root, Deserialize, Infallible};
use std::{fs::File, path::Path};

/// Carga un checkpoint desde disco usando mmap (zero-copy).
/// El archivo se mapea directamente en memoria sin deserialización adicional.
pub fn load_checkpoint(dir: &Path) -> anyhow::Result<SessionState> {
    let path = dir.join("state.rkyv");
    let file = File::open(&path)
        .map_err(|_| anyhow::anyhow!("Checkpoint no encontrado en {}", dir.display()))?;

    let mmap = unsafe { Mmap::map(&file)? };

    // Verificación y lectura zero-copy
    let archived = check_archived_root::<SessionState>(&mmap[..])
        .map_err(|e| anyhow::anyhow!("Checkpoint corrupto: {:?}", e))?;

    // Deserializar a SessionState owned (necesario para mutar el estado)
    let state: SessionState = archived
        .deserialize(&mut Infallible)
        .map_err(|e| anyhow::anyhow!("Checkpoint deserializar: {:?}", e))?;

    Ok(state)
}

/// Verifica si existe un checkpoint para el directorio dado.
pub fn checkpoint_exists(dir: &Path) -> bool {
    dir.join("state.rkyv").exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{schema::SessionState, writer::CheckpointWriter};
    use std::sync::Arc;
    use tokio::sync::RwLock;

    #[tokio::test]
    async fn test_write_then_read() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let state = Arc::new(RwLock::new(SessionState {
            session_id:      "test-session".to_string(),
            archive_path:    "/tmp/test.zip".to_string(),
            hash_string:     "$pkzip2$1*1*2*0*ff*00000000*0*1*8*0000000000000000*$/pkzip2$".to_string(),
            hashcat_mode:    17200,
            attack_mode:     3,
            total_keyspace:  1_000_000,
            tested_global:   42_000,
            found:           false,
            password:        String::new(),
            chunks_pending:  vec![],
            chunks_done:     vec![],
            created_at_unix: 0,
            saved_at_unix:   0,
        }));

        let writer = CheckpointWriter::new(dir.clone());
        writer.flush(&state).await.unwrap();

        let loaded = load_checkpoint(&dir).unwrap();
        assert_eq!(loaded.session_id, "test-session");
        assert_eq!(loaded.tested_global, 42_000);
    }
}
