use crypto_core::simd::verify_batch;
use rayon::prelude::*;

use super::WorkerEngine;

/// Motor nativo Rust con dispatch SIMD automático (AVX2 → SSE4.2 → scalar).
pub struct RustNativeEngine {
    pub crc32: u32,
}

impl WorkerEngine for RustNativeEngine {
    fn name(&self) -> &'static str {
        "rust-native"
    }

    fn test_password(&self, password: &[u8], archive_hash: &[u8]) -> bool {
        if archive_hash.len() < 12 {
            return false;
        }
        let mut header = [0u8; 12];
        header.copy_from_slice(&archive_hash[..12]);
        crypto_core::zip_crypto::verify_zipcrypto(password, &header, self.crc32)
    }

    fn test_batch(&self, passwords: &[Vec<u8>], archive_hash: &[u8]) -> Option<usize> {
        if archive_hash.len() < 12 {
            return None;
        }
        let mut header = [0u8; 12];
        header.copy_from_slice(&archive_hash[..12]);
        let refs: Vec<&[u8]> = passwords.iter().map(|v| v.as_slice()).collect();
        verify_batch(&refs, &header, self.crc32)
    }
}
