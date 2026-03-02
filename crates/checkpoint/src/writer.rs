use crate::schema::SessionState;
use rkyv::ser::{serializers::AllocSerializer, Serializer};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::RwLock,
    time::{interval, Duration},
};

const CHECKPOINT_INTERVAL_SECS: u64 = 30;

/// Persiste el estado de la sesión cada 30 segundos usando rkyv.
pub struct CheckpointWriter {
    dir: PathBuf,
}

impl CheckpointWriter {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Lanza una tarea Tokio que escribe el checkpoint periódicamente.
    ///
    /// Escritura atómica: primero escribe a `state.rkyv.tmp` y luego renombra,
    /// garantizando que no haya corrupción si el proceso muere a mitad de escritura.
    pub fn spawn(
        dir: PathBuf,
        state: Arc<RwLock<SessionState>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let writer = Self::new(dir);
            let mut ticker = interval(Duration::from_secs(CHECKPOINT_INTERVAL_SECS));
            loop {
                ticker.tick().await;
                if let Err(e) = writer.flush(&state).await {
                    tracing::warn!("Error guardando checkpoint: {}", e);
                }
            }
        })
    }

    /// Fuerza una escritura inmediata del checkpoint.
    pub async fn flush(&self, state: &Arc<RwLock<SessionState>>) -> anyhow::Result<()> {
        let mut snap = state.read().await.clone();
        snap.saved_at_unix = unix_now();

        let bytes = serialize_state(&snap)?;
        self.write_atomic(&bytes).await?;

        tracing::debug!(bytes = bytes.len(), "Checkpoint guardado");
        Ok(())
    }

    async fn write_atomic(&self, bytes: &[u8]) -> anyhow::Result<()> {
        let tmp_path = self.dir.join("state.rkyv.tmp");
        let dst_path = self.dir.join("state.rkyv");

        tokio::fs::create_dir_all(&self.dir).await?;
        tokio::fs::write(&tmp_path, bytes).await?;
        tokio::fs::rename(&tmp_path, &dst_path).await?;
        Ok(())
    }
}

fn serialize_state(state: &SessionState) -> anyhow::Result<Vec<u8>> {
    let mut ser = AllocSerializer::<4096>::default();
    ser.serialize_value(state)
        .map_err(|e| anyhow::anyhow!("rkyv serialize: {:?}", e))?;
    Ok(ser.into_serializer().into_inner().to_vec())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
