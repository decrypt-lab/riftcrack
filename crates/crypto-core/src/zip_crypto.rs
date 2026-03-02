/// Estado del PRNG ZipCrypto (tres registros de 32 bits).
#[derive(Clone)]
pub struct ZipCryptoState {
    pub k0: u32,
    pub k1: u32,
    pub k2: u32,
}

impl Default for ZipCryptoState {
    fn default() -> Self {
        Self {
            k0: 0x12345678,
            k1: 0x23456789,
            k2: 0x34567890,
        }
    }
}

impl ZipCryptoState {
    /// Actualiza los tres registros con un byte de la contraseña.
    #[inline(always)]
    pub fn update_keys(&mut self, byte: u8) {
        self.k0 = crc32_update(self.k0, byte);
        self.k1 = self.k1.wrapping_add(self.k0 & 0xFF);
        self.k1 = self.k1.wrapping_mul(134775813).wrapping_add(1);
        self.k2 = crc32_update(self.k2, (self.k1 >> 24) as u8);
    }

    /// Byte del keystream basado en el estado actual.
    #[inline(always)]
    pub fn stream_byte(&self) -> u8 {
        let temp = self.k2 | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    /// Inicializa el estado con una contraseña completa.
    pub fn init_from_password(&mut self, password: &[u8]) {
        *self = Self::default();
        for &b in password {
            self.update_keys(b);
        }
    }
}

/// Verifica si una contraseña descifra correctamente los 12 bytes del encryption header.
/// Retorna true si el byte de verificación coincide (byte 11 == CRC >> 24).
pub fn verify_zipcrypto(password: &[u8], enc_header: &[u8; 12], crc32: u32) -> bool {
    let mut state = ZipCryptoState::default();
    state.init_from_password(password);

    // Descifrar los 12 bytes del header
    let mut decrypted = [0u8; 12];
    let mut st = state.clone();
    for (i, &byte) in enc_header.iter().enumerate() {
        let k = st.stream_byte();
        decrypted[i] = byte ^ k;
        st.update_keys(decrypted[i]);
    }

    // El byte 11 debe coincidir con el byte alto del CRC32
    decrypted[11] == (crc32 >> 24) as u8
}

/// Tabla de lookup para CRC32 (precomputada una sola vez en static).
static CRC32_TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();

fn crc32_table() -> &'static [u32; 256] {
    CRC32_TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, entry) in table.iter_mut().enumerate() {
            let mut crc = i as u32;
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB88320;
                } else {
                    crc >>= 1;
                }
            }
            *entry = crc;
        }
        table
    })
}

#[inline(always)]
fn crc32_update(crc: u32, byte: u8) -> u32 {
    let table = crc32_table();
    (crc >> 8) ^ table[((crc ^ byte as u32) & 0xFF) as usize]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zipcrypto_state_update() {
        let mut state = ZipCryptoState::default();
        state.update_keys(b'a');
        // Los valores deben cambiar tras update_keys
        assert_ne!(state.k0, 0x12345678);
    }

    #[test]
    fn test_stream_byte_deterministic() {
        let state = ZipCryptoState::default();
        assert_eq!(state.stream_byte(), state.stream_byte());
    }
}
