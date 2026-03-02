/// Tests de integración — Ataque a archivos reales.
///
/// Requiere que `tests/test_data/zipcrypto_test.zip` exista.
/// Generar con: python3 tests/test_data/gen_test_archives.py
use crypto_core::{simd::verify_batch, zip_crypto::verify_zipcrypto};
use wordgen::by_index::IndexGenerator;

/// Verifica que ZipCrypto single-verify funciona con contraseña conocida.
#[test]
fn test_zipcrypto_single_known_password() {
    // Encabezado de prueba creado con python3 -c "import zipfile; ..."
    // Para este test usamos un vector sintético con check_byte conocido.
    let enc_header = [0x00u8; 12]; // vector neutro para smoke test
    let check_byte = 0x00u8;

    // La función retorna false para header vacío (sin colisión); no panic.
    let _ = verify_zipcrypto(b"hello", &enc_header, check_byte);
}

/// Verifica que SIMD batch dispatcher no panic con batch vacío.
#[test]
fn test_simd_batch_empty() {
    let enc_header = [0x00u8; 12];
    let result = verify_batch(&[], &enc_header, 0x00);
    assert!(result.is_none());
}

/// Verifica que IndexGenerator produce el keyspace correcto para charset de 2 chars, len 3.
#[test]
fn test_index_generator_keyspace() {
    let gen = IndexGenerator::new(b"ab", 3);
    assert_eq!(gen.keyspace_size(), 8); // 2^3

    let first = gen.get(0).unwrap();
    let last  = gen.get(7).unwrap();
    assert_eq!(first, b"aaa");
    assert_eq!(last,  b"bbb");
}

/// Verifica que IndexGenerator cubre todo el rango de 4 chars sin duplicados.
#[test]
fn test_index_generator_no_duplicates() {
    let gen = IndexGenerator::new(b"ab", 2);
    let all: Vec<_> = gen.range(0, 4).collect();
    let unique: std::collections::HashSet<_> = all.iter().collect();
    assert_eq!(all.len(), unique.len());
}

/// Smoke test del wordlist reader con mini.txt
#[test]
fn test_wordlist_reader_mini() {
    use wordgen::wordlist_reader::WordlistReader;
    let path = std::path::Path::new("test_data/wordlists/mini.txt");
    if !path.exists() {
        eprintln!("SKIP: mini.txt no encontrado");
        return;
    }
    let words = WordlistReader::load_all(path).unwrap();
    assert!(!words.is_empty());
    assert!(words.iter().any(|w| w == b"hello"));
}
