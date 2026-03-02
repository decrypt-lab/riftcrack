use async_nats::jetstream::{self, stream::Config as StreamConfig, stream::StorageType};

/// Nombres de los streams NATS JetStream de RiftCrack.
pub struct StreamNames;

impl StreamNames {
    pub const CHUNKS:  &'static str = "RIFT_CHUNKS";
    pub const RESULTS: &'static str = "RIFT_RESULTS";
    pub const METRICS: &'static str = "RIFT_METRICS";
}

/// Crea los tres streams necesarios si no existen (operación idempotente).
pub async fn create_streams(js: &jetstream::Context) -> anyhow::Result<()> {
    let stream_configs = [
        (StreamNames::CHUNKS,  vec!["RIFT_CHUNKS.>".to_string()]),
        (StreamNames::RESULTS, vec!["RIFT_RESULTS.>".to_string()]),
        (StreamNames::METRICS, vec!["RIFT_METRICS.>".to_string()]),
    ];

    for (name, subjects) in &stream_configs {
        js.get_or_create_stream(StreamConfig {
            name:     name.to_string(),
            subjects: subjects.clone(),
            max_age:  std::time::Duration::from_secs(86400 * 7), // 7 días
            storage:  StorageType::File,
            ..Default::default()
        })
        .await
        .map_err(|e| anyhow::anyhow!("Error creando stream {}: {}", name, e))?;

        tracing::debug!("Stream {} listo", name);
    }
    Ok(())
}
