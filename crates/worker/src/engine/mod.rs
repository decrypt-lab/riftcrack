pub mod hashcat_ffi;
pub mod opencl_engine;
pub mod rust_native;
pub mod selector;

use shared::types::CrackResult;

/// Trait que todos los motores de cracking deben implementar.
pub trait WorkerEngine: Send + Sync {
    /// Nombre identificador del motor (para logs y UI).
    fn name(&self) -> &'static str;

    /// Verifica si una contraseña descifra el hash dado.
    fn test_password(&self, password: &[u8], archive_hash: &[u8]) -> bool;

    /// Procesa un lote de contraseñas y retorna el índice del match, si hay.
    fn test_batch(&self, passwords: &[Vec<u8>], archive_hash: &[u8]) -> Option<usize> {
        passwords
            .iter()
            .position(|pwd| self.test_password(pwd, archive_hash))
    }
}
