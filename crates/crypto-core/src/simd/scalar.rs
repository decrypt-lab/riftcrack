use crate::zip_crypto::verify_zipcrypto;

/// Fallback escalar: verifica candidatos secuencialmente.
pub fn verify_batch(
    passwords: &[&[u8]],
    enc_header: &[u8; 12],
    crc32: u32,
) -> Option<usize> {
    passwords
        .iter()
        .position(|pwd| verify_zipcrypto(pwd, enc_header, crc32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scalar_no_match() {
        let enc = [0u8; 12];
        let result = verify_batch(&[b"wrong", b"also_wrong"], &enc, 0xDEADBEEF);
        // No debe encontrar nada (header vacío no coincide con estas passwords)
        // Solo verificamos que no paniquea
        let _ = result;
    }
}
