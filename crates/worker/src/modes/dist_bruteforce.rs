use shared::types::{CrackResult, WorkChunk};
use wordgen::by_index::IndexGenerator;

use crate::engine::WorkerEngine;

const BATCH_SIZE: usize = 8192;

// Alfabeto estándar para brute force: minúsculas + dígitos + mayúsculas
const DEFAULT_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Modo de fuerza bruta distribuida: el coordinator asigna rangos de índices,
/// cada worker genera candidatos por índice y los verifica.
pub struct DistBruteforce<'a> {
    engine: &'a dyn WorkerEngine,
}

impl<'a> DistBruteforce<'a> {
    pub fn new(engine: &'a dyn WorkerEngine) -> Self {
        Self { engine }
    }

    /// Ataca el rango `[chunk.range_start, chunk.range_end)` del keyspace.
    pub fn attack(&self, chunk: &WorkChunk) -> CrackResult {
        let gen = IndexGenerator::new(DEFAULT_ALPHABET, 1, 8);
        let mut tested = 0u64;

        let range_start = chunk.range_start;
        let range_end = chunk.range_end;

        // Generar y verificar en lotes para eficiencia cache
        let mut idx = range_start;
        while idx < range_end {
            let batch_end = (idx + BATCH_SIZE as u64).min(range_end);
            let batch: Vec<Vec<u8>> = (idx..batch_end)
                .filter_map(|i| gen.get(i))
                .collect();

            if let Some(match_pos) = self.engine.test_batch(&batch, &chunk.archive_hash) {
                let password = String::from_utf8_lossy(&batch[match_pos]).into_owned();
                return CrackResult {
                    chunk_id:  chunk.chunk_id.clone(),
                    session_id: chunk.session_id.clone(),
                    found:     true,
                    password,
                    tested:    tested + match_pos as u64 + 1,
                    ..Default::default()
                };
            }

            tested += batch.len() as u64;
            idx = batch_end;

            if tested % 1_000_000 == 0 {
                tracing::debug!(tested, chunk_id = %chunk.chunk_id, "Brute progress");
            }
        }

        CrackResult {
            chunk_id:  chunk.chunk_id.clone(),
            session_id: chunk.session_id.clone(),
            found:     false,
            tested,
            ..Default::default()
        }
    }
}
