use crate::zip_crypto::verify_zipcrypto;

/// Backend SSE 4.2: en esta implementación usamos el fallback escalar ya que
/// ZipCrypto no tiene operaciones SSE4.2 directas obvias; el salto se hace en
/// el dispatcher de `mod.rs`. Esta función existe para extensión futura.
pub fn verify_batch(
    passwords: &[&[u8]],
    enc_header: &[u8; 12],
    crc32: u32,
) -> Option<usize> {
    // Procesamos en chunks de 4 para aprovechar mejor el pipeline del CPU
    for (chunk_start, chunk) in passwords.chunks(4).enumerate() {
        for (i, pwd) in chunk.iter().enumerate() {
            if verify_zipcrypto(pwd, enc_header, crc32) {
                return Some(chunk_start * 4 + i);
            }
        }
    }
    None
}
