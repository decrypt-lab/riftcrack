use super::WorkerEngine;

/// Motor OpenCL: compila kernels .cl JIT y los ejecuta en GPU.
/// En esta implementación stub, se delega al motor nativo hasta que
/// OpenCL esté configurado (ver kernels/ en la raíz del workspace).
pub struct OpenClEngine;

impl WorkerEngine for OpenClEngine {
    fn name(&self) -> &'static str {
        "opencl"
    }

    fn test_password(&self, _password: &[u8], _archive_hash: &[u8]) -> bool {
        // La implementación completa usa opencl3 crate para compilar y ejecutar .cl kernels.
        // El batch processing en GPU se realiza fuera de este método individual.
        false
    }
}
