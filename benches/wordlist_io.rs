use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use wordgen::{
    by_index::IndexGenerator,
    wordlist_reader::WordlistReader,
};

fn bench_index_generator(c: &mut Criterion) {
    let charset = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let gen = IndexGenerator::new(charset, 6);

    let mut group = c.benchmark_group("wordgen/index_gen");

    for len in [4, 6, 8] {
        let g = IndexGenerator::new(charset, len);
        let size = 100_000_u64;
        group.throughput(Throughput::Elements(size));
        group.bench_with_input(BenchmarkId::new("length", len), &g, |b, g| {
            b.iter(|| {
                let _ = g.range(0, size);
            })
        });
    }
    group.finish();
}

fn bench_wordlist_load(c: &mut Criterion) {
    // Usa el mini wordlist del test data si existe; de lo contrario genera uno temporal.
    let path = std::path::Path::new("tests/test_data/wordlists/mini.txt");
    if !path.exists() {
        return;
    }

    let mut group = c.benchmark_group("wordgen/wordlist");
    group.throughput(Throughput::Elements(1));
    group.bench_function("load_all_sync", |b| {
        b.iter(|| WordlistReader::load_all(path).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench_index_generator, bench_wordlist_load);
criterion_main!(benches);
