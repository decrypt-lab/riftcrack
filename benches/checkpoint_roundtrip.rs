use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use checkpoint::{schema::SessionState, CheckpointWriter};
use std::sync::Arc;
use tokio::sync::RwLock;

fn make_state() -> SessionState {
    SessionState {
        session_id:      "bench-session".into(),
        archive_path:    "/tmp/test.zip".into(),
        hash_string:     "$pkzip2$1*2*...".into(),
        hashcat_mode:    17200,
        attack_mode:     0,
        total_keyspace:  1_000_000_000,
        tested_global:   500_000_000,
        found:           false,
        password:        String::new(),
        chunks_pending:  vec![],
        chunks_done:     vec![],
        created_at_unix: 0,
        saved_at_unix:   0,
    }
}

fn bench_checkpoint_write(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(RwLock::new(make_state()));

    let mut group = c.benchmark_group("checkpoint");
    group.throughput(Throughput::Elements(1));

    group.bench_function("rkyv_atomic_write", |b| {
        b.to_async(&rt).iter(|| async {
            let writer = CheckpointWriter::new(dir.path());
            writer.flush(&*state.read().await).await.unwrap();
        });
    });

    group.finish();
}

fn bench_checkpoint_read(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let state = make_state();

    // Pre-escribir para el read benchmark
    rt.block_on(async {
        let writer = CheckpointWriter::new(dir.path());
        writer.flush(&state).await.unwrap();
    });

    let mut group = c.benchmark_group("checkpoint");
    group.throughput(Throughput::Elements(1));

    group.bench_function("rkyv_mmap_read", |b| {
        b.iter(|| checkpoint::load_checkpoint(dir.path()).unwrap())
    });

    group.finish();
}

criterion_group!(benches, bench_checkpoint_write, bench_checkpoint_read);
criterion_main!(benches);
