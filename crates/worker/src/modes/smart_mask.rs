use shared::types::{CrackResult, WorkChunk};
use wordgen::mask_engine::MaskExpander;

use crate::engine::WorkerEngine;

const BATCH_SIZE: usize = 1024;

/// Modo SmartMask: genera candidatos usando una máscara Hashcat expandida.
/// Sin el crate `pcfg`, genera en orden secuencial dentro de la máscara.
pub struct SmartMaskMode<'a> {
    engine: &'a dyn WorkerEngine,
    expander: MaskExpander,
}

impl<'a> SmartMaskMode<'a> {
    pub fn new(engine: &'a dyn WorkerEngine) -> Self {
        Self {
            engine,
            expander: MaskExpander::new(),
        }
    }

    /// Ataca el espacio definido por `chunk.mask`.
    pub fn attack(&self, chunk: &WorkChunk) -> CrackResult {
        let mask = if chunk.mask.is_empty() {
            "?l?l?l?l?d?d".to_string()
        } else {
            chunk.mask.clone()
        };

        let charsets = match self.expander.parse_mask(&mask) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Máscara inválida '{}': {}", mask, e);
                return CrackResult {
                    chunk_id:  chunk.chunk_id.clone(),
                    session_id: chunk.session_id.clone(),
                    found:     false,
                    ..Default::default()
                };
            }
        };

        let keyspace = charsets.iter().map(|c| c.len() as u64).product::<u64>();
        let start = chunk.range_start.min(keyspace);
        let end   = chunk.range_end.min(keyspace);
        let mut tested = 0u64;

        let mut idx = start;
        while idx < end {
            let batch_end = (idx + BATCH_SIZE as u64).min(end);
            let batch: Vec<Vec<u8>> = (idx..batch_end)
                .map(|i| decode_mask_index(i, &charsets))
                .collect();

            if let Some(match_pos) = self.engine.test_batch(&batch, &chunk.archive_hash) {
                let pw = String::from_utf8_lossy(&batch[match_pos]).into_owned();
                return CrackResult {
                    chunk_id:  chunk.chunk_id.clone(),
                    session_id: chunk.session_id.clone(),
                    found:     true,
                    password:  pw,
                    tested:    tested + match_pos as u64 + 1,
                    ..Default::default()
                };
            }

            tested += batch.len() as u64;
            idx = batch_end;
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

/// Decodifica el índice N en un candidato usando los charsets de la máscara.
fn decode_mask_index(mut index: u64, charsets: &[Vec<u8>]) -> Vec<u8> {
    let len = charsets.len();
    let mut result = vec![0u8; len];
    for pos in (0..len).rev() {
        let base = charsets[pos].len() as u64;
        result[pos] = charsets[pos][(index % base) as usize];
        index /= base;
    }
    result
}
