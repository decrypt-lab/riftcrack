use async_nats::jetstream::{self};
use serde_json;
use shared::types::WorkChunk;
use tracing::debug;

use crate::streams::StreamNames;

/// Publica chunks de trabajo en el stream NATS JetStream con at-least-once delivery.
pub struct ChunkProducer {
    js: jetstream::Context,
}

impl ChunkProducer {
    /// Conecta a NATS y crea el productor. Crea los streams si no existen.
    pub async fn connect(nats_url: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| anyhow::anyhow!("NATS connect failed ({}): {}", nats_url, e))?;
        let js = jetstream::new(client);
        crate::streams::create_streams(&js).await?;
        Ok(Self { js })
    }

    /// Publica un WorkChunk en el stream. Retorna el sequence number asignado por NATS.
    pub async fn publish_chunk(&self, chunk: &WorkChunk) -> anyhow::Result<u64> {
        let subject = format!("{}.chunk.{}", StreamNames::CHUNKS, chunk.chunk_id);
        let payload = serde_json::to_vec(chunk)
            .map_err(|e| anyhow::anyhow!("chunk serialize: {}", e))?;

        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| anyhow::anyhow!("NATS publish: {}", e))?
            .await
            .map_err(|e| anyhow::anyhow!("NATS ack: {}", e))?;

        debug!(seq = ack.sequence, chunk_id = %chunk.chunk_id, "Chunk publicado");
        Ok(ack.sequence)
    }

    /// Publica señal STOP para todos los consumers de una sesión.
    pub async fn broadcast_stop(&self, session_id: &str, password: &str) -> anyhow::Result<()> {
        let subject = format!("{}.stop.{}", StreamNames::CHUNKS, session_id);
        self.js
            .publish(subject, password.as_bytes().to_vec().into())
            .await
            .map_err(|e| anyhow::anyhow!("NATS stop broadcast: {}", e))?
            .await
            .map_err(|e| anyhow::anyhow!("NATS stop ack: {}", e))?;
        Ok(())
    }
}
