/// Estima el ETA de un ataque basándose en la velocidad observada.
pub struct KeyspaceEstimator {
    total:   u64,
    tested:  u64,
    /// Promedio móvil exponencial de la velocidad (candidatos/segundo)
    avg_cps: f64,
}

impl KeyspaceEstimator {
    pub fn new(total: u64) -> Self {
        Self {
            total,
            tested:  0,
            avg_cps: 0.0,
        }
    }

    /// Actualiza con las nuevas mediciones.
    /// `new_tested` es el total acumulado; `elapsed_secs` es el tiempo desde el inicio.
    pub fn update(&mut self, new_tested: u64, elapsed_secs: f64) {
        self.tested = new_tested;
        if elapsed_secs > 0.0 {
            let cps = new_tested as f64 / elapsed_secs;
            // Promedio móvil exponencial α=0.2
            self.avg_cps = 0.8 * self.avg_cps + 0.2 * cps;
        }
    }

    /// Porcentaje de progreso (0..=100).
    pub fn progress_pct(&self) -> f64 {
        if self.total == 0 {
            return 100.0;
        }
        (self.tested as f64 / self.total as f64 * 100.0).min(100.0)
    }

    /// ETA estimado en segundos. `None` si la velocidad es desconocida.
    pub fn eta_secs(&self) -> Option<f64> {
        if self.avg_cps <= 0.0 {
            return None;
        }
        let remaining = self.total.saturating_sub(self.tested) as f64;
        Some(remaining / self.avg_cps)
    }
}
