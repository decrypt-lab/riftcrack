use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::Sha256;

/// Parámetros del header de cifrado RAR5.
pub struct Rar5Params {
    pub salt:              [u8; 16],
    pub check_value:       [u8; 8],
    pub iterations_log:    u8,   // iterations = 1 << iterations_log
}

/// Verifica si la contraseña es correcta para un archivo RAR5.
pub fn verify_rar5_password(password: &str, params: &Rar5Params) -> bool {
    let iterations = 1u32 << params.iterations_log;
    const KEY_LEN: usize = 32; // AES-256

    let mut dk = [0u8; KEY_LEN + 8]; // clave + password check value
    if pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &params.salt, iterations, &mut dk).is_err() {
        return false;
    }

    // Los últimos 8 bytes derivados son el "password check" de RAR5
    let derived_check = &dk[KEY_LEN..];
    derived_check == &params.check_value
}
