pub mod avx2;
pub mod scalar;
pub mod sse42;

use crate::zip_crypto::verify_zipcrypto;

/// Verifica un lote de contraseñas contra un encryption header ZipCrypto.
/// Selecciona la backend SIMD óptima en runtime usando CPUID.
///
/// Retorna el índice de la primera contraseña que coincide, o `None`.
pub fn verify_batch(
    passwords: &[&[u8]],
    enc_header: &[u8; 12],
    crc32: u32,
) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            return avx2::verify_batch(passwords, enc_header, crc32);
        }
        if is_x86_feature_detected!("sse4.2") {
            return sse42::verify_batch(passwords, enc_header, crc32);
        }
    }
    scalar::verify_batch(passwords, enc_header, crc32)
}
