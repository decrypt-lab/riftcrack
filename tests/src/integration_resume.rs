/// Tests de integración — Checkpoint: persistir y restaurar sesión.
use checkpoint::{load_checkpoint, schema::SessionState, CheckpointWriter};
use std::sync::Arc;
use tokio::sync::RwLock;

fn sample_state(tested: u128) -> SessionState {
    SessionState {
        session_id:      "test-resume-001".into(),
        archive_path:    "/tmp/test.zip".into(),
        hash_string:     "$pkzip2$test".into(),
        hashcat_mode:    17200,
        attack_mode:     0,
        total_keyspace:  1_000_000,
        tested_global:   tested,
        found:           false,
        password:        String::new(),
        chunks_pending:  vec![],
        chunks_done:     vec![],
        created_at_unix: 1_700_000_000,
        saved_at_unix:   1_700_000_001,
    }
}

/// Escribe un checkpoint y verifica que se puede leer correctamente.
#[tokio::test]
async fn test_checkpoint_write_and_read() {
    let dir = tempfile::tempdir().unwrap();
    let state = sample_state(500_000);

    let writer = CheckpointWriter::new(dir.path());
    writer.flush(&state).await.unwrap();

    let restored = load_checkpoint(dir.path()).unwrap();
    assert_eq!(restored.session_id,    state.session_id);
    assert_eq!(restored.tested_global, state.tested_global);
    assert_eq!(restored.archive_path,  state.archive_path);
}

/// Simula interrupción: escribe con progreso parcial, luego restaura.
#[tokio::test]
async fn test_checkpoint_resume_continuity() {
    let dir = tempfile::tempdir().unwrap();

    // "Primera ejecución" — guardar en 300_000
    {
        let state = sample_state(300_000);
        let writer = CheckpointWriter::new(dir.path());
        writer.flush(&state).await.unwrap();
    }

    // "Reanudación" — leer y verificar que el progreso se recobra
    let restored = load_checkpoint(dir.path()).unwrap();
    assert_eq!(restored.tested_global, 300_000);
    assert!(!restored.found);

    // Avanzar el progreso
    let state = Arc::new(RwLock::new(restored));
    {
        let mut s = state.write().await;
        s.tested_global = 600_000;
    }
    let writer = CheckpointWriter::new(dir.path());
    writer.flush(&*state.read().await).await.unwrap();

    let final_restored = load_checkpoint(dir.path()).unwrap();
    assert_eq!(final_restored.tested_global, 600_000);
}
