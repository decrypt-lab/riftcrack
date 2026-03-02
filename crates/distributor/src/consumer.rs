use async_nats::jetstream::{self, consumer::PullConsumer};
use serde_json;
use shared::types::{CrackResult, WorkChunk};
use tracing::{debug, warn};

use crate::streams::StreamNames;

/// Consume chunks de trabajo desde NATS JetStream con pull-based ack explícito.
pub struct ChunkConsumer {
    consumer: PullConsumer,
    results_js: jetstream::Context,
}

impl ChunkConsumer {
    /// Conecta a NATS y crea un consumer con el nombre de nodo dado.
    pub async fn connect(nats_url: &str, node_id: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| anyhow::anyhow!("NATS connect ({}): {}", nats_url, e))?;
        let js = jetstream::new(client.clone());
        let results_js = jetstream::new(client);

        crate::streams::create_streams(&js).await?;

        let stream = js
            .get_stream(StreamNames::CHUNKS)
            .await
            .map_err(|e| anyhow::anyhow!("NATS get stream: {}", e))?;

        // Consumer durable por node_id → re-entrega automática si el nodo cae
        let consumer = stream
            .get_or_create_consumer(
                node_id,
                jetstream::consumer::pull::Config {
                    durable_name: Some(node_id.to_string()),
                    ack_wait: std::time::Duration::from_secs(300),
                    filter_subject: format!("{}.chunk.>", StreamNames::CHUNKS),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("NATS consumer create: {}", e))?;

        Ok(Self { consumer, results_js })
    }

    /// Obtiene el próximo chunk disponible. Bloquea hasta que haya uno o timeout.
    pub async fn next_chunk(&self) -> anyhow::Result<Option<(WorkChunk, impl Ackable)>> {
        let mut messages = self
            .consumer
            .fetch()
            .max_messages(1)
            .messages()
            .await
            .map_err(|e| anyhow::anyhow!("NATS fetch: {}", e))?;

        if let Some(msg) = messages.next().await {
            let msg = msg.map_err(|e| anyhow::anyhow!("NATS message error: {}", e))?;
            let chunk: WorkChunk = serde_json::from_slice(&msg.payload)
                .map_err(|e| anyhow::anyhow!("WorkChunk deserialize: {}", e))?;
            debug!(chunk_id = %chunk.chunk_id, "Chunk recibido");
            Ok(Some((chunk, msg)))
        } else {
            Ok(None)
        }
    }

    /// Publica el resultado del cracking en el stream RIFT_RESULTS.
    pub async fn publish_result(&self, result: &CrackResult) -> anyhow::Result<()> {
        let subject = format!("{}.result.{}", StreamNames::RESULTS, result.session_id);
        let payload = serde_json::to_vec(result)?;
        self.results_js
            .publish(subject, payload.into())
            .await
            .map_err(|e| anyhow::anyhow!("NATS publish result: {}", e))?
            .await
            .map_err(|e| anyhow::anyhow!("NATS result ack: {}", e))?;
        Ok(())
    }
}

/// Trait helper para hacer ack de mensajes NATS.
pub trait Ackable {
    async fn ack(self) -> anyhow::Result<()>;
}

impl Ackable for async_nats::jetstream::Message {
    async fn ack(self) -> anyhow::Result<()> {
        self.ack()
            .await
            .map_err(|e| anyhow::anyhow!("NATS ack: {}", e))
    }
}
