use hmac::Hmac;
use pbkdf2::pbkdf2;
use rayon::prelude::*;
use sha1::Sha1;
use sha2::Sha256;

/// Deriva claves AES con PBKDF2-HMAC-SHA1 para N contraseñas en paralelo.
/// Retorna los índices de las contraseñas que coinciden con el `verifier`.
pub fn pbkdf2_sha1_batch(
    passwords: &[&str],
    salt: &[u8],
    iterations: u32,
    expected_verifier: &[u8],
) -> Vec<usize> {
    passwords
        .par_iter()
        .enumerate()
        .filter_map(|(i, &pwd)| {
            let mut dk = [0u8; 20]; // SHA1 output = 20 bytes
            pbkdf2::<Hmac<Sha1>>(pwd.as_bytes(), salt, iterations, &mut dk).ok()?;
            if &dk[..expected_verifier.len()] == expected_verifier {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

/// Deriva claves AES con PBKDF2-HMAC-SHA256 para N contraseñas en paralelo.
/// Retorna los índices de las contraseñas que coinciden.
pub fn pbkdf2_sha256_batch(
    passwords: &[&str],
    salt: &[u8],
    iterations: u32,
    expected_verifier: &[u8],
) -> Vec<usize> {
    passwords
        .par_iter()
        .enumerate()
        .filter_map(|(i, &pwd)| {
            let mut dk = [0u8; 32]; // SHA256 output = 32 bytes
            pbkdf2::<Hmac<Sha256>>(pwd.as_bytes(), salt, iterations, &mut dk).ok()?;
            // Comprobación del password verifier (2 bytes con WinZip AES)
            if dk[..expected_verifier.len()] == *expected_verifier {
                Some(i)
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pbkdf2_sha1_finds_correct() {
        // Derivar la clave esperada manualmente
        let pwd = "hello";
        let salt = b"saltsalt";
        let iters = 1000u32;
        let mut expected = [0u8; 20];
        pbkdf2::<Hmac<Sha1>>(pwd.as_bytes(), salt, iters, &mut expected).unwrap();

        let hits = pbkdf2_sha1_batch(&["wrong", "hello", "nope"], salt, iters, &expected);
        assert_eq!(hits, vec![1]);
    }

    #[test]
    fn test_pbkdf2_sha256_finds_correct() {
        let pwd = "abc123";
        let salt = b"randomsalt";
        let iters = 1000u32;
        let mut expected = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(pwd.as_bytes(), salt, iters, &mut expected).unwrap();

        let hits = pbkdf2_sha256_batch(&["abc123", "bad"], salt, iters, &expected);
        assert_eq!(hits, vec![0]);
    }
}
