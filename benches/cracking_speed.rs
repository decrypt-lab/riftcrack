use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use crypto_core::{
    pbkdf2_worker::{pbkdf2_sha1_batch, pbkdf2_sha256_batch},
    simd::verify_batch,
    zip_crypto::verify_zipcrypto,
};

// ─── ZipCrypto single ────────────────────────────────────────────────────────

fn bench_zipcrypto_single(c: &mut Criterion) {
    // Encabezado cifrado de prueba (12 bytes aleatorios)
    let enc_header = [0x8A, 0x3F, 0xC1, 0x77, 0xB4, 0x22, 0x91, 0xDE, 0x05, 0xFF, 0x60, 0x4B];
    let check_byte = 0x60_u8;

    c.bench_function("zipcrypto/single_verify", |b| {
        b.iter(|| verify_zipcrypto(b"password", &enc_header, check_byte))
    });
}

// ─── ZipCrypto batch via SIMD dispatch ───────────────────────────────────────

fn bench_zipcrypto_batch(c: &mut Criterion) {
    let enc_header = [0x8A, 0x3F, 0xC1, 0x77, 0xB4, 0x22, 0x91, 0xDE, 0x05, 0xFF, 0x60, 0x4B];
    let check_byte = 0x60_u8;

    let candidates: Vec<Vec<u8>> = (0..8192_u32)
        .map(|i| format!("pass{i}").into_bytes())
        .collect();

    let mut group = c.benchmark_group("zipcrypto_batch");
    for size in [256, 1024, 4096, 8192] {
        let batch: Vec<Vec<u8>> = candidates[..size].to_vec();
        group.throughput(Throughput::Elements(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &batch, |b, batch| {
            b.iter(|| verify_batch(batch, &enc_header, check_byte))
        });
    }
    group.finish();
}

// ─── PBKDF2-SHA1 batch ───────────────────────────────────────────────────────

fn bench_pbkdf2_sha1(c: &mut Criterion) {
    let passwords: Vec<Vec<u8>> = (0..64_u32)
        .map(|i| format!("password{i}").into_bytes())
        .collect();
    let salt = b"saltsalt";

    let mut group = c.benchmark_group("pbkdf2_sha1");
    for size in [8, 32, 64] {
        let batch = passwords[..size].to_vec();
        group.throughput(Throughput::Elements(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &batch, |b, batch| {
            b.iter(|| pbkdf2_sha1_batch(batch, salt, 1000, 20))
        });
    }
    group.finish();
}

// ─── PBKDF2-SHA256 batch ─────────────────────────────────────────────────────

fn bench_pbkdf2_sha256(c: &mut Criterion) {
    let passwords: Vec<Vec<u8>> = (0..32_u32)
        .map(|i| format!("secret{i}").into_bytes())
        .collect();
    let salt = b"randomsalt1234567";

    let mut group = c.benchmark_group("pbkdf2_sha256");
    for size in [4, 16, 32] {
        let batch = passwords[..size].to_vec();
        group.throughput(Throughput::Elements(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &batch, |b, batch| {
            b.iter(|| pbkdf2_sha256_batch(batch, salt, 1000, 32))
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_zipcrypto_single,
    bench_zipcrypto_batch,
    bench_pbkdf2_sha1,
    bench_pbkdf2_sha256,
);
criterion_main!(benches);
