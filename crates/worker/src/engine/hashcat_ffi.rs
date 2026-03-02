use super::WorkerEngine;

/// Motor basado en libhashcat FFI.
/// Cuando libhashcat no está disponible, todos los tests retornan `false`.
pub struct HashcatFfiEngine;

impl WorkerEngine for HashcatFfiEngine {
    fn name(&self) -> &'static str {
        "hashcat-ffi"
    }

    fn test_password(&self, _password: &[u8], _archive_hash: &[u8]) -> bool {
        // La implementación real usa hashcat_session_execute() via FFI.
        // El proceso completo de cracking se gestiona en bulk desde HashcatSession::execute().
        // Este método es un adapter para compatibilidad con el trait WorkerEngine.
        false
    }
}
