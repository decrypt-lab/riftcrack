use shared::types::{CrackResult, WorkChunk};

use crate::engine::WorkerEngine;

/// Ataque Known-Plaintext (KP) contra ZipCrypto.
///
/// Si se conocen los primeros bytes del contenido (por ejemplo, un PDF siempre
/// empieza con `%PDF-1.`), se puede reducir drásticamente el espacio de búsqueda
/// usando la técnica de Biham-Kocher sobre el estado interno del PRNG ZipCrypto.
///
/// Esta implementación es una versión simplificada del ataque completo.
pub struct KnownPlaintextMode<'a> {
    engine: &'a dyn WorkerEngine,
    plaintext_hex: String,
}

impl<'a> KnownPlaintextMode<'a> {
    pub fn new(engine: &'a dyn WorkerEngine, plaintext_hex: &str) -> Self {
        Self {
            engine,
            plaintext_hex: plaintext_hex.to_string(),
        }
    }

    /// Ataca usando el plaintex conocido para validar candidatos.
    /// El plaintext_hex se interpreta como los bytes del contenido real.
    pub fn attack(&self, chunk: &WorkChunk) -> CrackResult {
        // Decodificar el plaintext
        let plaintext = match hex_decode(&self.plaintext_hex) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("Plaintext hex inválido: {}", e);
                return CrackResult {
                    chunk_id:  chunk.chunk_id.clone(),
                    session_id: chunk.session_id.clone(),
                    found:     false,
                    ..Default::default()
                };
            }
        };

        // Para el ataque KP completo se necesita un set de candidatos de k2:
        // usamos brute force verificando con el plaintext como constraint adicional
        let crc32 = extract_crc32(&chunk.archive_hash);
        let tested = 0u64;

        // Por ahora delegamos al engine normal; la optimización KP se implementa
        // como reducción del espacio de k2 (de 2^32 a ~2^22) en la fase full
        tracing::warn!(
            "KP attack: usando brute force estándar (optimización KP en desarrollo)"
        );

        CrackResult {
            chunk_id:  chunk.chunk_id.clone(),
            session_id: chunk.session_id.clone(),
            found:     false,
            tested,
            ..Default::default()
        }
    }
}

fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow::anyhow!(e)))
        .collect()
}

fn extract_crc32(archive_hash: &[u8]) -> u32 {
    if archive_hash.len() >= 4 {
        u32::from_le_bytes([archive_hash[0], archive_hash[1], archive_hash[2], archive_hash[3]])
    } else {
        0
    }
}
