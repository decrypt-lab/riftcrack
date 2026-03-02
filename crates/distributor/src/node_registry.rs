use async_nats::{jetstream, Client};
use serde::{Deserialize, Serialize};
use shared::types::NodeInfo;
use tracing::{debug, info};

const KV_BUCKET: &str = "RIFT_NODES";

/// Gestiona el registro y descubrimiento de nodos worker via NATS KV store.
pub struct NodeRegistry {
    kv: jetstream::kv::Store,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEntry {
    pub info:          NodeInfo,
    pub registered_at: u64,
    pub last_ping:     u64,
}

impl NodeRegistry {
    /// Conecta al registro de nodos usando el KV store de NATS.
    pub async fn connect(nats_url: &str) -> anyhow::Result<Self> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| anyhow::anyhow!("NATS connect: {}", e))?;
        let js = jetstream::new(client);

        let kv = js
            .get_or_create_key_value(jetstream::kv::Config {
                bucket: KV_BUCKET.to_string(),
                history: 1,
                max_age: std::time::Duration::from_secs(300), // nodos expiran en 5 min sin ping
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("NATS KV create: {}", e))?;

        Ok(Self { kv })
    }

    /// Registra o actualiza un nodo en el KV store.
    pub async fn register(&self, info: &NodeInfo) -> anyhow::Result<()> {
        let entry = NodeEntry {
            info: info.clone(),
            registered_at: unix_now(),
            last_ping:      unix_now(),
        };
        let payload = serde_json::to_vec(&entry)?;
        self.kv
            .put(&info.node_id, payload.into())
            .await
            .map_err(|e| anyhow::anyhow!("NATS KV put: {}", e))?;
        info!(node_id = %info.node_id, "Nodo registrado");
        Ok(())
    }

    /// Devuelve la lista de nodos actualmente registrados.
    pub async fn list_nodes(&self) -> anyhow::Result<Vec<NodeEntry>> {
        let mut keys = self
            .kv
            .keys()
            .await
            .map_err(|e| anyhow::anyhow!("NATS KV keys: {}", e))?;

        let mut nodes = Vec::new();
        while let Some(key) = keys.next().await {
            let key = key.map_err(|e| anyhow::anyhow!("KV key error: {}", e))?;
            if let Ok(Some(entry)) = self.kv.get(&key).await {
                if let Ok(node) = serde_json::from_slice::<NodeEntry>(&entry) {
                    nodes.push(node);
                }
            }
        }
        Ok(nodes)
    }

    /// Elimina un nodo del registro (graceful shutdown).
    pub async fn deregister(&self, node_id: &str) -> anyhow::Result<()> {
        self.kv
            .delete(node_id)
            .await
            .map_err(|e| anyhow::anyhow!("NATS KV delete: {}", e))?;
        debug!(node_id, "Nodo eliminado del registro");
        Ok(())
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
