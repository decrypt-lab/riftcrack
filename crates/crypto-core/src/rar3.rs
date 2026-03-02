use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha1::Sha1;

/// Parámetros para descifrar un archivo RAR3.
pub struct Rar3Params {
    pub salt:        [u8; 8],
    pub enc_header:  [u8; 16],
    pub file_crc:    u32,
}

/// Verifica si la contraseña descifra correctamente un header RAR3.
/// Iterations = 131072 (2^17) por especificación RAR3.
pub fn verify_rar3_password(password: &str, params: &Rar3Params) -> bool {
    const ITERATIONS: u32 = 131_072;
    const KEY_LEN: usize = 16;
    const IV_LEN: usize = 16;

    let mut aes_key_and_iv = [0u8; KEY_LEN + IV_LEN];
    if pbkdf2::<Hmac<Sha1>>(
        password.as_bytes(),
        &params.salt,
        ITERATIONS,
        &mut aes_key_and_iv,
    )
    .is_err()
    {
        return false;
    }

    let key = &aes_key_and_iv[..KEY_LEN];
    let iv  = &aes_key_and_iv[KEY_LEN..KEY_LEN + IV_LEN];

    // Descifrar el header con AES-128-CBC
    use crate::aes_engine::AesEngine;
    let engine = match AesEngine::new(key) {
        Ok(e)  => e,
        Err(_) => return false,
    };

    let mut block = [0u8; 16];
    block.copy_from_slice(&params.enc_header);
    // XOR con IV para CBC
    for (b, &iv_byte) in block.iter_mut().zip(iv.iter()) {
        *b ^= iv_byte;
    }
    engine.decrypt_block(&mut block);

    // Verificación: los últimos 4 bytes del bloque descifrado deben ser el CRC32 del archivo
    let decrypted_crc = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    decrypted_crc == params.file_crc
}
