use aes::{
    cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit},
    Aes128, Aes192, Aes256,
};

/// Motor AES con detección de tamaño de clave en runtime.
pub enum AesEngine {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesEngine {
    /// Crea un motor a partir de una clave de 16, 24 o 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, &'static str> {
        match key.len() {
            16 => Ok(Self::Aes128(Aes128::new(GenericArray::from_slice(key)))),
            24 => Ok(Self::Aes192(Aes192::new(GenericArray::from_slice(key)))),
            32 => Ok(Self::Aes256(Aes256::new(GenericArray::from_slice(key)))),
            _  => Err("Longitud de clave AES inválida: debe ser 16, 24 o 32 bytes"),
        }
    }

    /// Descifra un bloque de 16 bytes in-place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let arr = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.decrypt_block(arr),
            Self::Aes192(c) => c.decrypt_block(arr),
            Self::Aes256(c) => c.decrypt_block(arr),
        }
    }

    /// Cifra un bloque de 16 bytes in-place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let arr = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(arr),
            Self::Aes192(c) => c.encrypt_block(arr),
            Self::Aes256(c) => c.encrypt_block(arr),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_roundtrip_128() {
        let key = [0u8; 16];
        let engine = AesEngine::new(&key).unwrap();
        let original = [1u8; 16];
        let mut block = original;
        engine.encrypt_block(&mut block);
        engine.decrypt_block(&mut block);
        assert_eq!(block, original);
    }

    #[test]
    fn test_aes_roundtrip_256() {
        let key = [0u8; 32];
        let engine = AesEngine::new(&key).unwrap();
        let original = [42u8; 16];
        let mut block = original;
        engine.encrypt_block(&mut block);
        engine.decrypt_block(&mut block);
        assert_eq!(block, original);
    }

    #[test]
    fn test_invalid_key_length() {
        assert!(AesEngine::new(&[0u8; 13]).is_err());
    }
}
