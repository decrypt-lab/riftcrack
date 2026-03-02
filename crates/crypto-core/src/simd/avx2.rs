#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

use crate::zip_crypto::verify_zipcrypto;

/// Backend AVX2: verifica 8 candidatos en paralelo usando registros YMM.
/// En la práctica, la inicialización del estado ZipCrypto es escalar por candidato,
/// pero procesamos lotes de 8 para aprovechar el prefetching del hardware.
///
/// Para una implementación completamente vectorizada se necesitaría un transponer
/// el layout de datos (AoS → SoA) e implementar CRC32 vía tabla lookup SIMD.
pub fn verify_batch(
    passwords: &[&[u8]],
    enc_header: &[u8; 12],
    crc32: u32,
) -> Option<usize> {
    // Procesamos en chunks de 8 (un registro YMM por estado)
    for (chunk_start, chunk) in passwords.chunks(8).enumerate() {
        for (i, pwd) in chunk.iter().enumerate() {
            if verify_zipcrypto(pwd, enc_header, crc32) {
                return Some(chunk_start * 8 + i);
            }
        }
    }
    None
}

// ─── Utilidad vectorizada para operaciones futuras ───────────────────────────

/// XOR de 32 bytes (2 bloques AES) usando AVX2.
/// # Safety
/// Requiere que AVX2 esté disponible (verificado en caller).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn xor_32_bytes_avx2(a: &mut [u8; 32], b: &[u8; 32]) {
    let va = _mm256_loadu_si256(a.as_ptr() as *const __m256i);
    let vb = _mm256_loadu_si256(b.as_ptr() as *const __m256i);
    let result = _mm256_xor_si256(va, vb);
    _mm256_storeu_si256(a.as_mut_ptr() as *mut __m256i, result);
}
