use super::cpu_probe::{probe_cpu, CpuCapabilities};

/// Configuración resultante del auto-tuner de hardware.
#[derive(Debug, Clone)]
pub struct TunerConfig {
    pub batch_size:         usize,
    pub thread_count:       usize,
    pub chunk_size:         usize,
    pub prefer_gpu:         bool,
    pub estimated_keyspace: u64,
    engine:                 EngineChoice,
}

#[derive(Debug, Clone, Copy)]
enum EngineChoice {
    RustNative,
    HashcatFfi,
    OpenCl,
}

impl TunerConfig {
    /// Configura el tuner según las capacidades del CPU (y opcionalmente GPU).
    pub fn from_cpu(cpu: &CpuCapabilities) -> Self {
        // Elegir chunk_size relativo a los cores disponibles
        let chunk_size = 1_000_000 * cpu.logical_cores;

        Self {
            batch_size:         super::cpu_probe::optimal_batch_size(cpu.l3_cache_kb, 32),
            thread_count:       cpu.logical_cores,
            chunk_size,
            prefer_gpu:         false,
            estimated_keyspace: 62u64.pow(6), // base62, longitud 6
            engine:             EngineChoice::RustNative,
        }
    }

    /// Nombre legible del motor seleccionado.
    pub fn engine_name(&self) -> &'static str {
        match self.engine {
            EngineChoice::RustNative => "rust-native",
            EngineChoice::HashcatFfi => "hashcat-ffi",
            EngineChoice::OpenCl     => "opencl",
        }
    }

    /// Construye la configuración detectando el hardware en runtime.
    pub fn detect() -> Self {
        let cpu = probe_cpu();
        tracing::debug!(
            model = %cpu.model_name,
            cores = cpu.logical_cores,
            aes_ni = cpu.has_aes_ni,
            avx2 = cpu.has_avx2,
            "CPU detectado"
        );
        Self::from_cpu(&cpu)
    }
}
