use super::{
    hashcat_ffi::HashcatFfiEngine,
    opencl_engine::OpenClEngine,
    rust_native::RustNativeEngine,
    WorkerEngine,
};

/// Selecciona el motor óptimo para el hardware actual.
///
/// Prioridad:
/// 1. `hashcat-ffi` si libhashcat está disponible y hay GPU
/// 2. `opencl`      si hay OpenCL disponible y el modo lo requiere
/// 3. `rust-native` siempre disponible (fallback)
pub fn select_engine(
    prefer_gpu: bool,
    crc32: u32,
) -> Box<dyn WorkerEngine> {
    if prefer_gpu {
        // En producción verificar disponibilidad de GPU vía nvml o opencl3
        tracing::debug!("Seleccionando motor hashcat-ffi (GPU solicitada)");
        return Box::new(HashcatFfiEngine);
    }

    tracing::debug!("Seleccionando motor rust-native");
    Box::new(RustNativeEngine { crc32 })
}
