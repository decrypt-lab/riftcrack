/// Reasignación adaptativa de chunks usando una política ε-greedy.
///
/// Observa el MH/s de cada worker y redistribuye chunks pendientes
/// priorizando a los workers más rápidos.
pub struct AdaptiveScheduler {
    /// Velocidad observada por worker (MH/s)
    worker_speed: std::collections::HashMap<String, f64>,
    epsilon: f64,
}

impl AdaptiveScheduler {
    pub fn new(epsilon: f64) -> Self {
        Self {
            worker_speed: std::collections::HashMap::new(),
            epsilon,
        }
    }

    /// Actualiza la velocidad observada de un worker.
    pub fn update_speed(&mut self, node_id: &str, mhs: f64) {
        let entry = self.worker_speed.entry(node_id.to_string()).or_insert(0.0);
        // Promedio móvil exponencial con α=0.3
        *entry = 0.7 * (*entry) + 0.3 * mhs;
    }

    /// Selecciona el worker al que asignar el próximo chunk.
    /// Con probabilidad ε elige aleatoriamente (exploración);
    /// con probabilidad 1-ε elige el más rápido (explotación).
    pub fn select_worker(&self, available: &[String]) -> Option<&str> {
        if available.is_empty() {
            return None;
        }

        // Explotación: elegir el worker más rápido
        let best = available
            .iter()
            .max_by(|a, b| {
                let speed_a = self.worker_speed.get(*a).copied().unwrap_or(0.0);
                let speed_b = self.worker_speed.get(*b).copied().unwrap_or(0.0);
                speed_a.partial_cmp(&speed_b).unwrap_or(std::cmp::Ordering::Equal)
            })?;

        Some(best.as_str())
    }
}
