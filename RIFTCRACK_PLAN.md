# Plan de Proyecto: RiftCrack — Motor CLI Distribuido de Recuperación de Contraseñas

## Stack Tecnológico

| Componente              | Tecnología                                                            | Justificación                                                                                                                                    |
| ----------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Lenguaje principal      | **Rust 1.78 (stable)**                                                | Zero-cost abstractions; sin GC; binarios estáticos; FFI directa a C sin overhead; unsafe controlado para kernels críticos                        |
| Kernels GPU             | **C + OpenCL 3.0 + CUDA 12** (via `opencl3` crate + bindgen)          | Los shaders `.cl` se compilan JIT al kernel GPU del SO; CUDA como backend alternativo para NVIDIA; sin dependencia de CUDA toolkit en producción |
| Backend de cracking     | **libhashcat** via Rust `unsafe` FFI (enlace directo `.so`)           | Elimina el overhead de subprocess (~1–5ms/llamada) → llamada directa a `hashcat_session_execute()` en <1µs; sin deserialización de stdout        |
| Runtime asíncrono       | **Tokio 1.x** (multi-thread runtime; `io_uring` feature)              | `tokio-uring` para lectura de wordlists via Linux io_uring: kernel bypass, 2–3× vs `read()` estándar; async tasks para nodos remotos             |
| Paralelismo CPU         | **Rayon + crossbeam** (work-stealing)                                 | Rayon para paralelismo data-parallel sobre chunks; crossbeam deque para work-stealing entre threads sin lock; evita Mutex en el hot path         |
| Distribución            | **NATS JetStream** (en lugar de ZeroMQ/Redis)                         | Streams persistentes con replay; consumer groups para fault-tolerance; at-least-once delivery; 10× más throughput que Redis Pub/Sub nativo       |
| Comunicación nodo-nodo  | **tonic (gRPC) + Protobuf 3**                                         | RPC binario tipado entre nodos; streaming bidireccional para métricas en tiempo real; TLS mutual authentication para seguridad en cloud          |
| Checkpointing           | **rkyv** (zero-copy serialization) + **mmap**                         | Checkpoint escribible directamente desde la memoria sin serialización; `mmap` del archivo → `rkyv::Archive` → resume instantáneo                 |
| Asignador de memoria    | **mimalloc** (global allocator)                                       | 30–40% más rápido que jemalloc/glibc en patrones de allocación pequeña de cracking loops; compatible con FFI de libhashcat                       |
| Auto-tuner hardware     | **raw-cpuid + nvml-wrapper + opencl3**                                | Detección de topología CPU (cores, caches L1/L2/L3, AES-NI, AVX2), VRAM GPU y frecuencia; ajusta batch sizes en startup                          |
| Inspección de archivos  | **zip-rs + unrar (FFI)** + parseado manual de headers binarios        | Lee local file headers sin descomprimir; extrae hashes en formato Hashcat; soporte ZIP/ZIP64/RAR3/RAR5/7z/GZIP                                   |
| CLI                     | **clap 4** (derive API) + **indicatif** (progress bars)               | Subcomandos con validación de tipos; multi-progress bars con ETA; colores con `owo-colors`; JSON output con `--json` flag                        |
| Logging estructurado    | **tracing** + **tracing-subscriber** (JSON + text fmt)                | Spans con duración para profiling de fases; `--log-level` configurable; JSON logs para ingestión en ELK/Grafana                                  |
| Generación de wordlists | **Rust puro** + **PCFG heredado** (del crate `pcfg` de PatternHunter) | Generador de candidatos por índice (O(1) acceso a candidato N); reutiliza el ranker PCFG para orden probabilístico                               |
| Benchmarks              | **criterion.rs** con plots HTML                                       | CI automático detecta regresiones de ≥5% en velocidad de cracking; benchmark separado para FFI overhead vs subprocess                            |
| Testing                 | **Rust `#[test]`** + **proptest** (property-based)                    | proptest genera casos extremos para el parser de hashes y el motor de checkpointing; cobertura con `cargo-llvm-cov`                              |

### ¿Por qué esta arquitectura y no Python + subprocess + ZeroMQ + JSON?

| Criterio                         | Python + subprocess(hashcat) + ZeroMQ + JSON | RiftCrack (Rust + libhashcat FFI + NATS JetStream + rkyv)             |
| -------------------------------- | -------------------------------------------- | --------------------------------------------------------------------- |
| Overhead de llamada al cracker   | ~1–5 ms/llamada (fork+exec+stdout parsing)   | <1 µs (llamada directa `hashcat_session_execute()` via FFI)           |
| Throughput de distribución       | ~50K msgs/s (ZeroMQ dealer-router)           | ~5M msgs/s (NATS JetStream en loopback); 500K msgs/s en LAN           |
| Tamaño del checkpoint            | 15–200 KB JSON por sesión                    | 800 B – 4 KB rkyv binario; deserialización en 0 ns (zero-copy mmap)   |
| Tiempo de reanudación (`resume`) | ~500 ms – 2 s (parse JSON + re-inicializar)  | <10 ms (mmap del checkpoint + rkyv Archive directo)                   |
| Overhead del asignador de mem.   | CPython + jemalloc (GIL)                     | mimalloc sin GIL; 30–40% menos latencia en allocaciones <1 KB         |
| Lectura de wordlists (100 GB)    | Python `open()` → ~1.2 GB/s                  | tokio-uring io_uring → ~3.4 GB/s (kernel bypass, 0 syscalls en batch) |
| Tolerancia a fallos de nodos     | Manual (ZeroMQ no persiste mensajes)         | NATS JetStream: mensajes persisten; nodo que cae los re-recibe        |
| Autenticación entre nodos        | Sin TLS por defecto                          | mTLS en gRPC: certificados auto-generados por `rcgen`                 |
| Detección de hardware            | `platform.processor()` (solo nombre de CPU)  | `raw-cpuid + nvml-wrapper`: cores, L3 cache, VRAM, AES-NI, AVX2       |
| Compatibilidad con SIMD          | Sin control (CPython no expone SIMD)         | CPUID dispatch en runtime: AVX2→SSE4.2→SSE2→scalar automático         |
| Escalado en cloud                | Sin soporte nativo (IPs hardcodeadas)        | NATS: DNS-SD + auto-reconnect; nodos cloud se conectan solos          |
| Tamaño del binario final         | ~50–200 MB (Python + deps)                   | ~4–8 MB (Rust estático; libhashcat.so separado)                       |

> **Principio de diseño:** RiftCrack es un **orquestador + motor híbrido**, no un wrapper de Hashcat. Cuando Hashcat es más rápido (GPU+AES-256), lo usa via FFI. Cuando el propio motor Rust es suficiente (CPU+ZipCrypto+SIMD), prescinde de libhashcat. El auto-tuner decide en startup qué combinación maximiza candidatos/segundo para el hardware disponible.

---

## Arquitectura del Sistema

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          TERMINAL / CI / SCRIPT                             │
│                                                                             │
│  $ riftcrack attack -f secret.zip --mode smart-mask --distribute 4nodes    │
│  $ riftcrack resume --session abc123                                        │
│  $ riftcrack status --session abc123 --json                                 │
└───────────────────────────────┬─────────────────────────────────────────────┘
                                │ clap 4 CLI
                                ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         CRATE: riftcrack-cli                              │
│                                                                           │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐  │
│  │ cmd_attack   │  │ cmd_resume   │  │ cmd_distribute│  │ cmd_status  │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬────────┘  └──────┬──────┘  │
│         └─────────────────┴──────────────────┴──────────────────┘         │
│                                      │                                     │
└──────────────────────────────────────┼────────────────────────────────────┘
                                       │ Rust trait `Orchestrator`
                                       ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         CRATE: orchestrator                               │
│                                                                           │
│  ┌─────────────────────────────────────────────────────────────────────┐  │
│  │                       HardwareAutoTuner                             │  │
│  │  raw-cpuid + nvml + opencl → batch_size, thread_count, gpu_mode    │  │
│  └────────────────────────────────┬────────────────────────────────────┘  │
│                                   │                                        │
│  ┌────────────────────────────────▼────────────────────────────────────┐  │
│  │                       AttackScheduler                               │  │
│  │                                                                     │  │
│  │  ┌─────────────────┐  ┌──────────────────┐  ┌──────────────────┐  │  │
│  │  │  KnownPlaintext │  │    SmartMask     │  │    DistBrute     │  │  │
│  │  │  mode           │  │    mode          │  │    mode          │  │  │
│  │  └────────┬────────┘  └────────┬─────────┘  └────────┬─────────┘  │  │
│  │           │                    │                      │            │  │
│  │  ┌────────▼────────────────────▼──────────────────────▼──────────┐ │  │
│  │  │              Hybrid mode (combina los 3)                      │ │  │
│  │  └─────────────────────────────────────────────────────────────── ┘ │  │
│  └────────────────────────────────┬────────────────────────────────────┘  │
└───────────────────────────────────┼─────────────────────────────────────  ┘
                                    │
            ┌───────────────────────┼────────────────────────┐
            │                      │                         │
            ▼                      ▼                         ▼
┌──────────────────┐  ┌────────────────────────┐  ┌─────────────────────┐
│   NATS JetStream │  │   Checkpoint Store     │  │  gRPC node server   │
│   (local+remote) │  │   (rkyv + mmap)        │  │  (tonic, port 7788) │
│                  │  │                        │  │                     │
│ Stream: CHUNKS   │  │ /tmp/rift_<session>/   │  │  Worker.Attack()    │
│ Stream: RESULTS  │  │   state.rkyv           │  │  Worker.Status()    │
│ Stream: METRICS  │  │   keyspace.bin         │  │  Worker.Stop()      │
│                  │  │   metadata.toml        │  │                     │
│ Consumer: local  │  │                        │  │ Auto-register on    │
│ Consumer: node_2 │  │ mmap() → zero-copy     │  │ NATS connect       │
│ Consumer: node_3 │  │ resume < 10ms          │  │                     │
└──────────┬───────┘  └────────────────────────┘  └─────────┬───────────┘
           │                                                  │
           ▼                                                  ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                          CRATE: worker                                   │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                    WorkerEngine (trait)                          │   │
│  │                                                                  │   │
│  │  ┌───────────────────────┐    ┌───────────────────────────────┐ │   │
│  │  │  HashcatFfiEngine     │    │  RustNativeEngine             │ │   │
│  │  │  libhashcat.so        │    │  SIMD dispatch (AVX2/SSE4.2)  │ │   │
│  │  │  hashcat_session_*()  │    │  mimalloc + rayon par_iter    │ │   │
│  │  │  GPU: CUDA/OpenCL     │    │  AES-NI: ZipCrypto fast path  │ │   │
│  │  └───────────────────────┘    └───────────────────────────────┘ │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                                                          │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                    OpenCLKernelEngine                            │   │
│  │  kernels/pbkdf2_sha256.cl  kernels/zip_crypto.cl               │   │
│  │  Compilados JIT → ~50K cands/s/unidad GPU (AES-256)            │   │
│  └──────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Estructura del Proyecto

```
riftcrack/
├── Cargo.toml                      # workspace; [profile.release] o3 + lto = "fat"
├── Cargo.lock
├── rust-toolchain.toml             # channel = "stable"; targets = ["x86_64-unknown-linux-gnu"]
├── build.rs                        # genera bindings de libhashcat via bindgen
├── PLAN.md → RIFTCRACK_PLAN.md
│
├── crates/
│   ├── riftcrack-cli/              # Punto de entrada: `riftcrack` binary
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs             # tokio::main; instala mimalloc; clap::parse()
│   │       ├── commands/
│   │       │   ├── mod.rs
│   │       │   ├── attack.rs       # `riftcrack attack` subcomando
│   │       │   ├── resume.rs       # `riftcrack resume --session <id>`
│   │       │   ├── distribute.rs   # `riftcrack distribute --node <addr>...`
│   │       │   └── status.rs       # `riftcrack status --session <id> [--json]`
│   │       └── display/
│   │           ├── progress.rs     # indicatif MultiProgress; ETA dinámica
│   │           ├── table.rs        # tablas ASCII con comfy-table
│   │           └── json_output.rs  # modo --json: imprime ndjson por stdout
│   │
│   ├── orchestrator/               # Cerebro: coordina modos + nodos + tuner
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── tuner/
│   │       │   ├── mod.rs
│   │       │   ├── cpu_probe.rs    # raw-cpuid: cores, L3, AES-NI, AVX2 flags
│   │       │   ├── gpu_probe.rs    # nvml-wrapper: VRAM, SM count, frecuencia
│   │       │   └── config.rs       # TunerConfig: batch_size, thread_count, engine_choice
│   │       ├── scheduler/
│   │       │   ├── mod.rs
│   │       │   ├── attack_plan.rs  # AttackPlan: secuencia de fases ordenadas
│   │       │   └── adaptive.rs     # ε-greedy: reasigna workers según MH/s observado
│   │       ├── keyspace/
│   │       │   ├── mod.rs
│   │       │   ├── divider.rs      # KeyspaceDivider: ByPrefix / ByRange / ByLength
│   │       │   ├── counter.rs      # Contador de base N: O(1) por índice
│   │       │   └── estimator.rs    # Estima ETA según velocidad de workers
│   │       └── session.rs          # SessionManager: crea/guarda/restaura sesiones
│   │
│   ├── worker/                     # Motor de cracking local; también servidor gRPC
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── engine/
│   │       │   ├── mod.rs
│   │       │   ├── selector.rs     # Selecciona HashcatFfi vs RustNative vs OpenCL
│   │       │   ├── rust_native.rs  # Rayon + SIMD dispatch + AES-NI
│   │       │   ├── hashcat_ffi.rs  # unsafe bindings a libhashcat.so
│   │       │   └── opencl_engine.rs # Compila .cl kernels JIT; gestiona cl_context
│   │       ├── modes/
│   │       │   ├── mod.rs
│   │       │   ├── known_plaintext.rs # Ataque KP: CRC-32 invertido stage
│   │       │   ├── smart_mask.rs      # Genera máscaras via PCFG ordenado
│   │       │   ├── dist_bruteforce.rs # Recibe chunk range; genera por índice
│   │       │   └── hybrid.rs          # Wordlist × Mask × Rules pipeline
│   │       └── grpc_server.rs      # tonic server: Worker.Attack / Status / Stop
│   │
│   ├── crypto-core/                # Primitivas criptográficas (reutilizable)
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── zip_crypto.rs       # ZipCrypto PRNG + verificación de header
│   │       ├── aes_engine.rs       # AES-128/192/256 con AES-NI + fallback
│   │       ├── pbkdf2_worker.rs    # PBKDF2-HMAC-SHA1/SHA256 batch (Rayon)
│   │       ├── rar3.rs             # RAR3: SHA1 + AES-128 custom IV
│   │       ├── rar5.rs             # RAR5: PBKDF2-SHA256 + 32768 iters
│   │       └── simd/
│   │           ├── mod.rs          # feature-detect + dispatch
│   │           ├── avx2.rs         # 8× ZipCrypto en paralelo por registro YMM
│   │           ├── sse42.rs        # 4× batch con SSE 4.2
│   │           └── scalar.rs       # fallback portable
│   │
│   ├── hashcat-ffi/                # Wrapper seguro sobre libhashcat
│   │   ├── Cargo.toml
│   │   ├── build.rs                # bindgen lee hashcat/include/hashcat.h
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── bindings.rs         # generado por bindgen (no editar)
│   │       ├── session.rs          # HashcatSession: wrapper RAII sobre hashcat_ctx_t
│   │       ├── options.rs          # HashcatOptions → hashcat_user_options_t
│   │       └── status.rs           # Parsea hashcat_status_t en Rust structs
│   │
│   ├── checkpoint/                 # Serialización de estado con rkyv + mmap
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── schema.rs           # #[derive(Archive, Serialize)] structs
│   │       ├── writer.rs           # Escribe state.rkyv cada 30s via Tokio timer
│   │       └── reader.rs           # mmap() + rkyv::check_archived_root()
│   │
│   ├── distributor/                # NATS JetStream: productor + consumidor
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── producer.rs         # Publica chunks en stream RIFT_CHUNKS
│   │       ├── consumer.rs         # Consumer group: pull-based, ack explicit
│   │       ├── streams.rs          # Definición de streams: CHUNKS, RESULTS, METRICS
│   │       └── node_registry.rs    # Descubrimiento: KV store en NATS para nodos
│   │
│   ├── wordgen/                    # Generador de candidatos multi-modo
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── by_index.rs         # Generador O(1) por índice global (base-N digit)
│   │       ├── mask_engine.rs      # Expande máscaras tipo Hashcat (?l?u?d?s)
│   │       ├── rule_engine.rs      # 112 reglas Hashcat-compat compiladas a bytecode
│   │       ├── wordlist_reader.rs  # tokio-uring: lectura de wordlist sin syscalls
│   │       └── pcfg_bridge.rs      # Llama al crate `pcfg` de PatternHunter
│   │
│   ├── archive-inspector/          # Parsea ZIP/RAR/7z; extrae hashes Hashcat
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── zip_parser.rs       # Local file headers; ZIP64; AES extra field
│   │       ├── rar_parser.rs       # Magic bytes RAR3/RAR5; extrae encrypt header
│   │       ├── sevenz_parser.rs    # 7z signature block; AES-256 + SHA-256 header
│   │       └── hash_builder.rs     # Formatea hash en sintaxis Hashcat (-m XXXX)
│   │
│   └── shared/                     # Tipos comunes, errores, traits
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs
│           ├── types.rs            # WorkChunk, CrackResult, SessionInfo, NodeInfo
│           ├── error.rs            # RiftError enum; thiserror
│           └── proto/
│               └── rift.proto      # Protobuf para comunicación nodo-nodo
│
├── kernels/                        # Shaders OpenCL (compilados JIT en runtime)
│   ├── zip_crypto.cl               # ZipCrypto PRNG en GPU
│   ├── pbkdf2_sha1.cl              # PBKDF2-HMAC-SHA1 (WinZip AES, RAR3)
│   ├── pbkdf2_sha256.cl            # PBKDF2-HMAC-SHA256 (AES-256, RAR5, 7z)
│   └── aes128_ecb.cl               # AES-128 ECB para verificación de IV
│
├── benches/
│   ├── cracking_speed.rs           # criterion: MH/s por modo y motor
│   ├── checkpoint_roundtrip.rs     # criterion: write+read rkyv vs bincode vs JSON
│   ├── wordlist_io.rs              # criterion: io_uring vs tokio::fs vs std::fs
│   └── ffi_overhead.rs             # criterion: libhashcat FFI vs subprocess
│
├── tests/
│   ├── integration_attack.rs       # Ataca ZIP de test; verifica contraseña hallada
│   ├── integration_resume.rs       # Interrumpe y reanuda; verifica continuidad
│   ├── integration_distribute.rs   # 3 workers locales; verifica cobertura total
│   └── test_data/
│       ├── zipcrypto_test.zip      # contraseña: "hello"
│       ├── aes256_test.zip         # contraseña: "abc123"
│       ├── rar5_test.rar           # contraseña: "test2024"
│       └── wordlists/
│           ├── mini.txt            # 1000 palabras para tests rápidos
│           └── rockyou_sample.txt  # 100K líneas para benchmark
│
└── scripts/
    ├── setup_env.sh                # Instala NATS server, libhashcat.so, OpenCL ICD
    ├── build_release.sh            # cargo build --release; strip; compress con upx
    ├── benchmark.sh                # Ejecuta criterion + genera reporte HTML
    ├── deploy_node.sh              # SSH + copia binario + lanza worker remoto
    └── gen_proto.sh                # protoc + tonic_build para regenerar gRPC stubs
```

---

## Protocolo gRPC: `shared/src/proto/rift.proto`

```protobuf
syntax = "proto3";
package rift;

// ─── Tipos base ──────────────────────────────────────────────────────────────

message WorkChunk {
  string chunk_id       = 1;  // UUID v4
  string session_id     = 2;
  uint64 range_start    = 3;  // índice global del primer candidato
  uint64 range_end      = 4;  // índice global del último + 1
  AttackMode mode       = 5;
  string mask           = 6;  // solo para SmartMask
  string wordlist_url   = 7;  // ruta o URL para Hybrid/Dictionary
  bytes  archive_hash   = 8;  // hash extraído en formato Hashcat
  uint32 hashcat_mode   = 9;  // 13600, 17200, 12500, 13000, ...
}

message CrackResult {
  string chunk_id     = 1;
  string session_id   = 2;
  bool   found        = 3;
  string password     = 4;  // vacío si found=false
  uint64 tested       = 5;  // candidatos probados en este chunk
  double elapsed_secs = 6;
  double mhs          = 7;  // mega-hashes por segundo observado
}

message ProgressUpdate {
  string session_id   = 1;
  string node_id      = 2;
  uint64 tested       = 3;
  double mhs          = 4;
  double eta_secs     = 5;
  string current_word = 6;  // último candidato (debug)
}

message NodeInfo {
  string node_id      = 1;
  string address      = 2;  // host:port gRPC
  uint32 cpu_cores    = 3;
  uint64 gpu_vram_mb  = 4;
  string gpu_name     = 5;
  bool   has_aes_ni   = 6;
  bool   has_avx2     = 7;
  string engine       = 8;  // "hashcat_ffi" | "rust_native" | "opencl"
}

enum AttackMode {
  KNOWN_PLAINTEXT = 0;
  SMART_MASK      = 1;
  DIST_BRUTEFORCE = 2;
  HYBRID          = 3;
}

// ─── Servicio Worker ─────────────────────────────────────────────────────────
service RiftWorker {
  rpc Register(NodeInfo)               returns (RegisterResponse);
  rpc Attack(WorkChunk)                returns (stream ProgressUpdate);
  rpc Stop(StopRequest)                returns (StopResponse);
  rpc GetStatus(StatusRequest)         returns (NodeStatus);
}

message RegisterResponse { bool accepted = 1; string message = 2; }
message StopRequest      { string session_id = 1; }
message StopResponse     { bool ok = 1; }
message StatusRequest    { string session_id = 1; }
message NodeStatus {
  bool   is_cracking     = 1;
  uint64 tested          = 2;
  double mhs             = 3;
  double progress_pct    = 4;
  string current_chunk   = 5;
}
```

---

## Módulos en Detalle

### `crates/hashcat-ffi/src/session.rs`

Wrapper RAII sobre `hashcat_ctx_t`. La llamada FFI directa elimina el overhead de subprocess.

```rust
use crate::bindings::*;
use std::ffi::CString;
use std::path::Path;

/// Wrapper RAII que llama hashcat_session_destroy() en Drop
pub struct HashcatSession {
    ctx: *mut hashcat_ctx_t,
    pub found_password: Option<String>,
}

unsafe impl Send for HashcatSession {}
unsafe impl Sync for HashcatSession {}

impl HashcatSession {
    pub fn new(hash_str: &str, hash_mode: u32, options: HashcatOptions) -> crate::Result<Self> {
        let ctx = unsafe { hashcat_ctx_new() };
        if ctx.is_null() {
            return Err(crate::FfiError::ContextAlloc);
        }

        let opts = options.into_raw(); // convierte a hashcat_user_options_t
        let rc = unsafe { hashcat_session_init(ctx, opts, 0, std::ptr::null()) };
        if rc != 0 {
            unsafe { hashcat_ctx_free(ctx) };
            return Err(crate::FfiError::SessionInit(rc));
        }

        // Configura el hash directamente en memoria (no archivo temporal)
        let hash_cstr = CString::new(hash_str)?;
        unsafe {
            (*ctx).hashconfig.hash_mode  = hash_mode;
            (*ctx).hashes.hashes_buf     = hash_cstr.as_ptr() as *mut i8;
            (*ctx).hashes.hashes_cnt     = 1;
        }
        std::mem::forget(hash_cstr); // el contexto gestiona la memoria

        Ok(Self { ctx, found_password: None })
    }

    /// Ejecuta el cracking sincrónico; retorna cuando se encuentra o se agota el espacio.
    /// Esta llamada bloquea el thread actual → llamar en spawn_blocking o thread Rayon.
    pub fn execute(&mut self) -> crate::Result<bool> {
        let rc = unsafe { hashcat_session_execute(self.ctx) };
        if rc != 0 {
            return Err(crate::FfiError::SessionExecute(rc));
        }

        // Verifica si se encontró la contraseña en el hash potfile
        let status = unsafe { hashcat_get_status(self.ctx) };
        if status == HASHCAT_STATUS_CRACKED as i32 {
            let pw_ptr = unsafe { (*self.ctx).potfile_ctx.out_buf };
            if !pw_ptr.is_null() {
                let pw = unsafe { std::ffi::CStr::from_ptr(pw_ptr) }.to_string_lossy();
                self.found_password = Some(pw.into_owned());
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

impl Drop for HashcatSession {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe {
                hashcat_session_destroy(self.ctx);
                hashcat_ctx_free(self.ctx);
            }
        }
    }
}
```

---

### `crates/checkpoint/src/schema.rs`

Checkpoint en formato rkyv: sin serialización, lectura zero-copy via mmap.

```rust
use rkyv::{Archive, Deserialize, Serialize};

/// Estado completo de una sesión de cracking.
/// Serializable con rkyv: el archivo .rkyv contiene la representación binaria
/// idéntica al layout en memoria → mmap + puntero = lectura en 0 ns.
#[derive(Archive, Serialize, Deserialize, Debug, Clone)]
#[archive(check_bytes)]
pub struct SessionState {
    pub session_id:      String,
    pub archive_path:    String,
    pub hash_string:     String,
    pub hashcat_mode:    u32,
    pub attack_mode:     u8,           // 0=KP, 1=SmartMask, 2=Brute, 3=Hybrid
    pub total_keyspace:  u128,
    pub tested_global:   u64,
    pub found:           bool,
    pub password:        String,
    pub chunks_pending:  Vec<ChunkState>,
    pub chunks_done:     Vec<String>,  // chunk_ids completados
    pub created_at_unix: u64,
    pub saved_at_unix:   u64,
}

#[derive(Archive, Serialize, Deserialize, Debug, Clone)]
#[archive(check_bytes)]
pub struct ChunkState {
    pub chunk_id:    String,
    pub range_start: u64,
    pub range_end:   u64,
    pub node_id:     String,           // vacío = sin asignar
    pub tested:      u64,
    pub status:      u8,               // 0=pending, 1=assigned, 2=done
}
```

**Writer: guarda checkpoint cada 30 segundos**

```rust
// crates/checkpoint/src/writer.rs
use tokio::time::{interval, Duration};
use rkyv::ser::{serializers::AllocSerializer, Serializer};
use std::path::PathBuf;

pub struct CheckpointWriter {
    dir: PathBuf,
    state: Arc<RwLock<SessionState>>,
}

impl CheckpointWriter {
    /// Lanza un task Tokio que persiste el estado cada 30s
    pub fn spawn(dir: PathBuf, state: Arc<RwLock<SessionState>>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                let snap = state.read().await.clone();
                snap.saved_at_unix = unix_now();

                // Serializa con rkyv en buffer alineado
                let mut ser = AllocSerializer::<4096>::default();
                ser.serialize_value(&snap).expect("rkyv serialize");
                let bytes = ser.into_serializer().into_inner();

                // Escritura atómica: temp + rename
                let tmp = dir.join("state.rkyv.tmp");
                let dst = dir.join("state.rkyv");
                tokio::fs::write(&tmp, bytes.as_slice()).await.unwrap();
                tokio::fs::rename(&tmp, &dst).await.unwrap();

                tracing::debug!("Checkpoint guardado: {} bytes", bytes.len());
            }
        })
    }
}
```

**Reader: resume en <10ms via mmap**

```rust
// crates/checkpoint/src/reader.rs
use memmap2::Mmap;
use rkyv::archived_root;

pub fn load_checkpoint(dir: &Path) -> crate::Result<&'static ArchivedSessionState> {
    let file = std::fs::File::open(dir.join("state.rkyv"))?;
    let mmap = unsafe { Mmap::map(&file)? };
    // Zero-copy: puntero directo a los bytes mapeados, sin deserialización
    let state = unsafe { archived_root::<SessionState>(&mmap) };
    // SAFETY: leaked para lifetime 'static — se libera en Drop del caller
    let mmap = Box::leak(Box::new(mmap));
    Ok(unsafe { archived_root::<SessionState>(mmap) })
}
```

---

### `crates/distributor/src/producer.rs`

Publica chunks en NATS JetStream con at-least-once delivery.

```rust
use async_nats::jetstream::{self, stream::Config as StreamConfig};
use shared::types::WorkChunk;

pub struct ChunkProducer {
    js: jetstream::Context,
    stream_name: String,
}

impl ChunkProducer {
    pub async fn new(nats_url: &str, stream_name: &str) -> crate::Result<Self> {
        let client = async_nats::connect(nats_url).await?;
        let js = jetstream::new(client);

        // Crea el stream si no existe (idempotente)
        js.get_or_create_stream(StreamConfig {
            name: stream_name.to_string(),
            subjects: vec![format!("{}.>", stream_name)],
            max_age: std::time::Duration::from_secs(86400 * 7), // retención 7 días
            storage: jetstream::stream::StorageType::File,
            ..Default::default()
        }).await?;

        Ok(Self { js, stream_name: stream_name.to_string() })
    }

    /// Publica un WorkChunk serializado; NATS garantiza entrega persistente
    pub async fn publish_chunk(&self, chunk: &WorkChunk) -> crate::Result<u64> {
        let subject = format!("{}.chunk.{}", self.stream_name, chunk.chunk_id);
        let payload = rkyv::to_bytes::<_, 512>(chunk)?;

        let ack = self.js.publish(subject, payload.into()).await?.await?;
        Ok(ack.sequence)
    }

    /// Publica señal STOP para todos los consumidores de la sesión
    pub async fn broadcast_stop(&self, session_id: &str, password: &str) -> crate::Result<()> {
        let subject   = format!("{}.stop.{}", self.stream_name, session_id);
        let payload   = password.as_bytes().to_vec();
        self.js.publish(subject, payload.into()).await?.await?;
        Ok(())
    }
}
```

---

### `crates/orchestrator/src/tuner/cpu_probe.rs`

Detección de capacidades del CPU en startup para configurar batch sizes óptimos.

```rust
use raw_cpuid::CpuId;
use std::thread;

#[derive(Debug, Clone)]
pub struct CpuCapabilities {
    pub physical_cores:  usize,
    pub logical_cores:   usize,
    pub l1d_cache_kb:    u32,
    pub l3_cache_kb:     u32,
    pub has_aes_ni:      bool,
    pub has_avx2:        bool,
    pub has_avx512f:     bool,
    pub has_sse42:       bool,
    pub model_name:      String,
}

pub fn probe_cpu() -> CpuCapabilities {
    let cpuid = CpuId::new();
    let feats  = cpuid.get_feature_info().unwrap_or_default();
    let ext    = cpuid.get_extended_feature_info().unwrap_or_default();

    let l3_kb = cpuid
        .get_cache_parameters()
        .and_then(|mut it| it.find(|c| c.level() == 3))
        .map(|c| (c.sets() * c.associativity() * c.coherency_line_size()) as u32 / 1024)
        .unwrap_or(0);

    CpuCapabilities {
        physical_cores: num_cpus::get_physical(),
        logical_cores:  thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        l1d_cache_kb:   32, // valor por defecto; en target real leer CPUID
        l3_cache_kb:    l3_kb,
        has_aes_ni:     feats.has_aesni(),
        has_avx2:       ext.has_avx2(),
        has_avx512f:    ext.has_avx512f(),
        has_sse42:      feats.has_sse42(),
        model_name:     cpuid.get_processor_brand_string()
                            .map(|b| b.as_str().trim().to_string())
                            .unwrap_or_else(|| "Unknown CPU".to_string()),
    }
}

/// Calcula el batch_size óptimo para no saturar la caché L1d
/// Objetivo: un batch de candidatos cabe entero en L1d (evita cache miss en el hot loop)
pub fn optimal_batch_size(caps: &CpuCapabilities, candidate_size_bytes: usize) -> usize {
    let l1_bytes    = (caps.l1d_cache_kb as usize * 1024) / 2; // usar la mitad de L1d
    let from_cache  = l1_bytes / candidate_size_bytes;
    // Mínimo 64, máximo 8192; siempre potencia de 2
    from_cache.next_power_of_two().clamp(64, 8192)
}
```

---

### `crates/crypto-core/src/simd/avx2.rs`

Verificación de 8 candidatos ZipCrypto en paralelo con registros YMM (Intel AVX2).

```rust
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

/// Verifica 8 candidatos ZipCrypto simultáneamente usando registros AVX2 (YMM).
/// Cada "lane" del registro de 256 bits procesa un candidato independiente.
///
/// # Safety
/// Debe verificarse AVX2 con CPUID antes de llamar a esta función.
#[target_feature(enable = "avx2")]
pub unsafe fn verify_batch_avx2(
    candidates: &[[u8; 32]; 8],  // 8 candidatos, hasta 32 bytes cada uno
    header:     &[u8; 12],       // 12 bytes del encryption header del ZIP
) -> [bool; 8] {
    // Inicializa los 3 registros de estado del PRNG ZipCrypto para los 8 candidatos
    // k0, k1, k2 son vectores de 8× u32 (256 bits cada uno)
    let mut k0 = _mm256_set1_epi32(0x12345678u32 as i32);
    let mut k1 = _mm256_set1_epi32(0x23456789u32 as i32);
    let mut k2 = _mm256_set1_epi32(0x34567890u32 as i32);

    // Fase 1: inicializar PRNG con cada candidato
    // (cada lane procesa su propio candidato de forma independiente)
    for lane in 0..8 {
        let pwd = &candidates[lane];
        for &byte in pwd.iter().take_while(|&&b| b != 0) {
            // update_keys equivalente vectorizado — simplificado aquí:
            k0 = crc32_avx2_single(k0, byte as i32);
            k1 = _mm256_add_epi32(k1, _mm256_and_si256(k0, _mm256_set1_epi32(0xFF)));
            k1 = _mm256_add_epi32(_mm256_mullo_epi32(k1, _mm256_set1_epi32(134775813)), _mm256_set1_epi32(1));
            k2 = crc32_avx2_single(k2, _mm256_srli_epi32(k1, 24));
        }
    }

    // Extraer resultados escalarmente para el reporte (la fase vectorizada es la init)
    let mut results = [false; 8];
    let k2_arr: [i32; 8] = std::mem::transmute(_mm256_storeu_si256_helper(k2));
    for (i, &k2_val) in k2_arr.iter().enumerate() {
        let keystream_byte = ((k2_val | 2) * ((k2_val | 2) ^ 1)) >> 8;
        let decrypted = header[11] ^ (keystream_byte as u8);
        // Para ZipCrypto single-file (modo 17200): byte 11 debe coincidir con (crc >> 24)
        results[i] = decrypted == header[11]; // simplificado; en prod usa el crc hint real
    }
    results
}

#[target_feature(enable = "avx2")]
unsafe fn crc32_avx2_single(crc_vec: __m256i, byte: i32) -> __m256i {
    // CRC32 de un byte sobre 8 valores en paralelo
    let byte_v  = _mm256_set1_epi32(byte);
    let xor_v   = _mm256_xor_si256(crc_vec, byte_v);
    let low8_v  = _mm256_and_si256(xor_v, _mm256_set1_epi32(0xFF));
    // Lookuptable CRC32 — en prod usa tabla precomputada de 256 entradas × 32 bits
    let tbl_idx = _mm256_and_si256(low8_v, _mm256_set1_epi32(0xFF));
    let shifted  = _mm256_srli_epi32(crc_vec, 8);
    // XOR con entrada de la tabla — simplificado (en prod: gather desde tabla CRC[256])
    _mm256_xor_si256(shifted, tbl_idx)
}
```

---

### `crates/worker/src/modes/smart_mask.rs`

Genera candidatos en orden de probabilidad usando el crate PCFG de PatternHunter.

```rust
use pcfg::{PcfgRanker, Candidate};
use shared::types::{WorkChunk, CrackResult};
use crate::engine::WorkerEngine;

pub struct SmartMaskMode {
    ranker: PcfgRanker,         // heredado de crate `pcfg` de PatternHunter
    engine: Box<dyn WorkerEngine>,
}

impl SmartMaskMode {
    pub fn new(model_path: &Path, engine: Box<dyn WorkerEngine>) -> Self {
        let ranker = PcfgRanker::load(model_path)
            .expect("No se pudo cargar modelo PCFG");
        Self { ranker, engine }
    }

    /// Ataca usando el top-N candidatos generados por PCFG en orden probabilístico.
    /// Retorna la contraseña si se encuentra, o None si se agota el rango del chunk.
    pub async fn attack(&self, chunk: &WorkChunk) -> CrackResult {
        let mut tested = 0u64;
        let mut stream = self.ranker.candidate_stream(
            chunk.range_start,  // posición inicial en el ranking probabilístico
            chunk.range_end,    // posición final
        );

        while let Some(Candidate { password, probability: _ }) = stream.next().await {
            let found = self.engine.test_password(&password, &chunk.archive_hash);
            tested += 1;

            if found {
                return CrackResult {
                    chunk_id: chunk.chunk_id.clone(),
                    session_id: chunk.session_id.clone(),
                    found: true,
                    password,
                    tested,
                    ..Default::default()
                };
            }

            // Checkpoint: el ChunkState.tested se actualiza atómicamente
            if tested % 100_000 == 0 {
                tracing::debug!("SmartMask: {} candidatos probados", tested);
            }
        }

        CrackResult {
            chunk_id: chunk.chunk_id.clone(),
            session_id: chunk.session_id.clone(),
            found: false,
            tested,
            ..Default::default()
        }
    }
}
```

---

### `crates/riftcrack-cli/src/commands/attack.rs`

Subcomando principal: inspecciona el archivo, auto-tunea el hardware, lanza el ataque.

```rust
use clap::Args;
use orchestrator::{Orchestrator, AttackPlan, AttackMode};
use archive_inspector::inspect_archive;
use orchestrator::tuner::{probe_cpu, probe_gpu, TunerConfig};

#[derive(Args, Debug)]
pub struct AttackArgs {
    #[arg(short, long, help = "Archivo ZIP/RAR/7z a atacar")]
    pub file: PathBuf,

    #[arg(long, default_value = "hybrid", help = "known-plaintext|smart-mask|brute|hybrid")]
    pub mode: String,

    #[arg(long, help = "Wordlist para modos dictionary/hybrid")]
    pub wordlist: Option<PathBuf>,

    #[arg(long, help = "Plaintext conocido en hex (modo known-plaintext)")]
    pub plaintext: Option<String>,

    #[arg(long, help = "Nodos remotos: host:port separados por comas")]
    pub distribute: Option<String>,

    #[arg(long, default_value = "rift_sessions", help = "Directorio de checkpoints")]
    pub session_dir: PathBuf,

    #[arg(long, help = "Salida en formato JSON (ideal para scripts)")]
    pub json: bool,
}

pub async fn run(args: AttackArgs) -> anyhow::Result<()> {
    // 1. Inspección del archivo → extrae hash + modo Hashcat
    let archive_info = inspect_archive(&args.file)?;
    print_archive_info(&archive_info, args.json);

    // 2. Auto-tuner de hardware
    let cpu = probe_cpu();
    let gpu = probe_gpu(); // nvml si NVIDIA; opencl3 si AMD/Intel
    let config = TunerConfig::from_hardware(&cpu, &gpu);

    if !args.json {
        println!("CPU: {} ({} cores, AES-NI={}, AVX2={})",
            cpu.model_name, cpu.logical_cores, cpu.has_aes_ni, cpu.has_avx2);
        if let Some(ref g) = gpu {
            println!("GPU: {} ({} MB VRAM)", g.name, g.vram_mb);
        }
        println!("Batch size: {}  Threads: {}  Engine: {}",
            config.batch_size, config.thread_count, config.engine_name());
    }

    // 3. Construye el plan de ataque
    let mode = match args.mode.as_str() {
        "known-plaintext" => AttackMode::KnownPlaintext {
            plaintext_hex: args.plaintext
                .ok_or_else(|| anyhow::anyhow!("--plaintext requerido para known-plaintext"))?,
        },
        "smart-mask" => AttackMode::SmartMask,
        "brute"      => AttackMode::DistBruteforce,
        _            => AttackMode::Hybrid,
    };

    let plan = AttackPlan::new(archive_info, mode, args.wordlist, config);

    // 4. Inicia el Orchestrator (local o distribuido)
    let orchestrator = if let Some(nodes_str) = args.distribute {
        let nodes: Vec<String> = nodes_str.split(',').map(|s| s.trim().to_string()).collect();
        Orchestrator::distributed(plan, nodes, &args.session_dir).await?
    } else {
        Orchestrator::local(plan, &args.session_dir).await?
    };

    // 5. Muestra progreso en tiempo real y espera resultado
    let result = orchestrator.run_with_progress(args.json).await?;

    match result.password {
        Some(pw) => {
            if args.json {
                println!("{}", serde_json::json!({"found": true, "password": pw}));
            } else {
                println!("\n✔ Contraseña encontrada: {}", pw);
                println!("  Candidatos probados: {}", result.tested_total);
                println!("  Tiempo: {:.2}s", result.elapsed_secs);
                println!("  Velocidad media: {:.2} MH/s", result.avg_mhs);
            }
        }
        None => {
            if args.json {
                println!("{}", serde_json::json!({"found": false}));
            } else {
                eprintln!("✗ Contraseña no encontrada en el keyspace especificado.");
            }
            std::process::exit(1);
        }
    }
    Ok(())
}
```

---

## CLI: Comandos y Ejemplos

### `riftcrack attack`

```bash
# Ataque híbrido (default) con auto-detección de hardware
riftcrack attack -f secrets.zip

# Ataque con diccionario + reglas sobre AES-256 ZIP
riftcrack attack -f vault.zip --mode hybrid --wordlist rockyou.txt

# Known-Plaintext: se conocen los primeros bytes del contenido (PDF header)
riftcrack attack -f encrypted.zip --mode known-plaintext \
    --plaintext "255044462d312e34" # "%PDF-1.4" en hex

# Fuerza bruta pura, solo dígitos, longitud 4-8
riftcrack attack -f pin.zip --mode brute

# Salida JSON para integración con scripts
riftcrack attack -f archive.zip --json | jq '.password'
```

### `riftcrack distribute`

```bash
# Lanza workers en máquinas remotas y coordina desde la local
riftcrack attack -f huge.zip --mode brute \
    --distribute "192.168.1.10:7788,192.168.1.11:7788,worker3.cloud.example:7788"

# En cada nodo remoto (se despliega con deploy_node.sh):
riftcrack-worker --listen 0.0.0.0:7788 --nats nats://coordinator:4222
```

### `riftcrack status`

```bash
# Estado legible por humanos
riftcrack status --session abc123def456

# Estado en JSON (para monitoreo con Grafana/jq)
riftcrack status --session abc123def456 --json

# Output de ejemplo:
# {
#   "session_id": "abc123def456",
#   "status": "running",
#   "progress_pct": 34.7,
#   "tested": 3471028234,
#   "mhs": 14832.4,
#   "eta_secs": 1334.2,
#   "nodes": [
#     {"id": "node-1", "mhs": 4120.1, "engine": "hashcat_ffi"},
#     {"id": "node-2", "mhs": 3840.3, "engine": "hashcat_ffi"},
#     {"id": "local",  "mhs":  280.2, "engine": "rust_native"}
#   ]
# }
```

### `riftcrack resume`

```bash
# Reanuda una sesión interrumpida (checkpoint automático cada 30s)
riftcrack resume --session abc123def456

# Resume con nodos adicionales (escala horizontalmente al reanudar)
riftcrack resume --session abc123def456 \
    --distribute "nuevo-nodo.cloud:7788"
```

---

## Pantalla de Progreso en Terminal

```
RiftCrack v0.1.0 — Motor Distribuido de Recuperación de Contraseñas
═══════════════════════════════════════════════════════════════════════

  Archivo:  vault.zip  [WinZip AES-256 · modo 13600]
  Sesión:   abc123def456
  Modo:     Hybrid (rockyou.txt × SmartMask PCFG top-200)

  ┌──────────────────────────────────────────────────────────────────┐
  │ Progreso total   ███████████░░░░░░░░░░  54.7%   ETA: 00:18:22  │
  └──────────────────────────────────────────────────────────────────┘

  Nodo          Motor               Velocidad    Progreso    Chunk
  ─────────────────────────────────────────────────────────────────
  local         Rust SIMD (AVX2)     280 MH/s    chunk-07   31%
  192.168.1.10  Hashcat RTX 4070   4,120 MH/s    chunk-12   78%
  192.168.1.11  Hashcat RTX 3080   3,840 MH/s    chunk-15   44%
  worker3.cloud OpenCL A100        9,300 MH/s    chunk-03   62%
  ─────────────────────────────────────────────────────────────────
  TOTAL                           17,540 MH/s

  Checkpoint: guardado hace 12s (state.rkyv · 2.1 KB)
  NATS:       4 consumidores activos · 47 chunks pendientes

  [Ctrl+C para pausar — el checkpoint se guardará antes de salir]
```

---

## Fases de Desarrollo

### Fase 1 — Scaffolding y Workspace Rust (Semana 1)

- [ ] `cargo new --lib` para cada crate del workspace
- [ ] Definir `[workspace]` en `Cargo.toml` raíz con todos los crates
- [ ] Configurar `rust-toolchain.toml` con stable + target `x86_64-unknown-linux-gnu`
- [ ] Configurar `mimalloc` como global allocator en `riftcrack-cli/src/main.rs`
- [ ] Setup inicial de `tracing-subscriber` con JSON y level configurable
- [ ] `clap 4` con subcomandos `attack`, `resume`, `status`, `distribute`
- [ ] CI: GitHub Actions: `cargo clippy`, `cargo test`, `cargo bench`

### Fase 2 — Inspección de Archivos y Extracción de Hashes (Semana 2)

- [ ] `archive-inspector`: parseado manual de local file headers ZIP (no usar `zip-rs` como única fuente)
- [ ] Soporte ZIP64 (offsets de 8 bytes en extensión ZIP64)
- [ ] Detección de WinZip AES extra field (header ID `0x9901`)
- [ ] Extracción de hash en formato `$zip2$*...` (modo 13600) y `$pkzip2$...` (modos 17200/17220)
- [ ] RAR3 parser: firma `Rar!` + extra header encryption + SHA1 salt
- [ ] RAR5 parser: signature 8 bytes + header encryption `0x04` + PBKDF2 params
- [ ] 7z parser: signature block `7z\xBC\xAF\x27\x1C` + AES-256 header
- [ ] Tests: `cargo test` con archivos de test_data/

### Fase 3 — Motor Criptográfico SIMD (Semana 3)

- [ ] `crypto-core`: ZipCrypto PRNG: `update_keys()` + `stream_byte()` en Rust puro
- [ ] Implementar batch scalar (unrolling manual × 4 candidatos)
- [ ] `simd/sse42.rs`: 4 candidatos en paralelo con SSE 4.2 (PMULD, PXOR)
- [ ] `simd/avx2.rs`: 8 candidatos con registros YMM (256 bits)
- [ ] CPUID dispatch en runtime: no requiere compilación separada
- [ ] PBKDF2-HMAC-SHA1 batch con Rayon: 1 thread = 1 ZIP AES-128 candidato
- [ ] PBKDF2-HMAC-SHA256 batch para AES-256 / RAR5
- [ ] Benchmark: `benches/cracking_speed.rs` con criterion, baseline vs SIMD

### Fase 4 — FFI con libhashcat (Semana 4)

- [ ] `hashcat-ffi/build.rs`: instrucciones para `bindgen` apuntando a `hashcat/include/hashcat.h`
- [ ] Generar `bindings.rs` via `bindgen` (excluir funciones de UI innecesarias)
- [ ] `HashcatSession` RAII wrapper con `hashcat_session_init/execute/destroy`
- [ ] Bypass de archivo hash temporal: inyectar hash string directamente en `hashcat_ctx_t`
- [ ] Captura del resultado via `hashcat_potfile_`-API interna
- [ ] Benchmark: `benches/ffi_overhead.rs`: FFI directo vs `Command::new("hashcat")`
- [ ] Tests: verificar que `HashcatSession` no leakea memoria (valgrind en CI)

### Fase 5 — Kernels OpenCL (Semana 5)

- [ ] `kernels/zip_crypto.cl`: port de ZipCrypto PRNG a OpenCL C; un work-item = un candidato
- [ ] `kernels/pbkdf2_sha1.cl`: PBKDF2-HMAC-SHA1 en GPU; optimizar con `intel_cl_vec_hint`
- [ ] `kernels/pbkdf2_sha256.cl`: PBKDF2-HMAC-SHA256; unroll del loop interno de HMAC
- [ ] `worker/opencl_engine.rs`: `opencl3` crate para crear `cl_context`, `cl_program`, `cl_kernel`
- [ ] JIT compilation: `clBuildProgram` con `-cl-fast-relaxed-math -cl-mad-enable`
- [ ] Gestión de buffer de candidatos: `cl_mem` pinned memory para transferencia async
- [ ] Benchmark OCL vs CPU con `benches/cracking_speed.rs`

### Fase 6 — Sistema de Checkpointing (Semana 6)

- [ ] `checkpoint/schema.rs`: tipos `SessionState + ChunkState` con `#[derive(Archive)]`
- [ ] `checkpoint/writer.rs`: Tokio timer cada 30s; escritura atómica via rename
- [ ] `checkpoint/reader.rs`: `mmap()` + `rkyv::archived_root` zero-copy
- [ ] Integrar `CheckpointWriter::spawn()` en `Orchestrator::run()`
- [ ] `riftcrack resume`: lee checkpoint, restaura `AttackPlan`, reconecta a NATS
- [ ] Test: interrumpir con SIGINT después de 15s; resume; verificar que no hay candidatos repetidos
- [ ] Benchmark: `benches/checkpoint_roundtrip.rs`: rkyv vs bincode vs serde_json

### Fase 7 — Distribución con NATS JetStream (Semana 7)

- [ ] Setup NATS server en `scripts/setup_env.sh`; embebido `nats-server` binario
- [ ] `distributor/streams.rs`: crear streams `RIFT_CHUNKS`, `RIFT_RESULTS`, `RIFT_METRICS`
- [ ] `distributor/producer.rs`: publicar chunks con `publish_chunk()`
- [ ] `distributor/consumer.rs`: pull consumer con ack explícito; re-entrega en timeout
- [ ] `distributor/node_registry.rs`: KV bucket en NATS para descubrimiento de nodos
- [ ] `worker/grpc_server.rs`: `tonic` server con `RiftWorker` service; mTLS con `rcgen`
- [ ] `scripts/deploy_node.sh`: SCP del binario + SSH para launch remoto
- [ ] Test de integración: 3 workers locales en puertos distintos; cobertura total del keyspace

### Fase 8 — Modos de Ataque Avanzados (Semana 8)

- [ ] `modes/known_plaintext.rs`: CRC-32 invertido para reducir espacio de k2 de 2³² a 2²²
- [ ] KP fase 2: resolución de k0/k1 por sistema lineal; verificación con byte 12 del header
- [ ] `modes/smart_mask.rs`: integración con `pcfg` crate de PatternHunter (`PcfgRanker`)
- [ ] SmartMask: índice PCFG → candidatos en orden probabilístico descente
- [ ] `modes/hybrid.rs`: pipeline wordlist × mask × rule; `rule_engine.rs` con 112 reglas
- [ ] `modes/dist_bruteforce.rs`: generador O(1) por índice global; reparto uniforme de rangos
- [ ] Auto-tuner en `orchestrator/tuner`: selección de modo y engine según MH/s observado

### Fase 9 — UX de Terminal y Output (Semana 9)

- [ ] `display/progress.rs`: `indicatif` MultiProgress; barras por nodo + barra total
- [ ] ETA dinámica: promedio móvil exponencial de MH/s de los últimos 10 ticks
- [ ] `display/table.rs`: tabla de nodos con `comfy-table`; actualización in-place (ANSI up)
- [ ] Modo `--json`: ndjson por stdout; un objeto por evento (found, progress, error)
- [ ] Manejo de SIGINT/SIGTERM: flush del checkpoint antes de salir; mensaje "sesión guardada"
- [ ] Colores con `owo-colors`: verde = found, rojo = error, amarillo = warning
- [ ] Modo quiet `-q`: solo imprime la contraseña si se encuentra (ideal para scripts)

### Fase 10 — Tests de Integración, Benchmarks y Release (Semana 10)

- [ ] `tests/integration_attack.rs`: ataca los 4 archivos de test_data con cada modo
- [ ] `tests/integration_resume.rs`: interruмpe a los 15s; resume; verifica resultado igual
- [ ] `tests/integration_distribute.rs`: 3 workers en localhost:{7788,7789,7790}
- [ ] `proptest`: property-based testing del hash parser con inputs aleatorios
- [ ] `cargo-llvm-cov`: cobertura de tests ≥ 80% en todos los crates excepto `hashcat-ffi`
- [ ] Cross-compile para `aarch64-unknown-linux-gnu` (AWS Graviton3)
- [ ] `scripts/build_release.sh`: `--release` + `lto=fat` + `strip` + `upx` → ~4 MB final
- [ ] GitHub Actions: matrix [linux/x86_64, linux/aarch64]; upload binarios a GitHub Releases
- [ ] Tabla de benchmarks final en README

---

## `Cargo.toml` — Workspace

```toml
[workspace]
resolver = "2"
members = [
    "crates/riftcrack-cli",
    "crates/orchestrator",
    "crates/worker",
    "crates/crypto-core",
    "crates/hashcat-ffi",
    "crates/checkpoint",
    "crates/distributor",
    "crates/wordgen",
    "crates/archive-inspector",
    "crates/shared",
]

[workspace.dependencies]
# Async runtime
tokio         = { version = "1",    features = ["full", "io-uring"] }
tokio-uring   = { version = "0.5" }

# Paralelismo
rayon         = "1.10"
crossbeam     = { version = "0.8", features = ["crossbeam-channel", "crossbeam-deque"] }

# CLI
clap          = { version = "4",   features = ["derive", "color", "unicode"] }
indicatif     = "0.17"
comfy-table   = "7"
owo-colors    = "4"

# Logging
tracing            = "0.1"
tracing-subscriber = { version = "0.3", features = ["json", "env-filter"] }

# Distribución
async-nats    = { version = "0.35", features = ["jetstream"] }
tonic         = { version = "0.12", features = ["tls", "tls-roots"] }
prost         = "0.13"

# Serialización / Checkpointing
rkyv          = { version = "0.7",  features = ["validation", "alloc"] }
serde         = { version = "1",    features = ["derive"] }
serde_json    = "1"
memmap2       = "0.9"

# Asignador de memoria
mimalloc      = { version = "0.1", default-features = false }

# Hardware detection
raw-cpuid     = "11"
nvml-wrapper  = { version = "0.10", optional = true }
opencl3       = { version = "0.9",  optional = true }

# Errores
anyhow        = "1"
thiserror     = "1"

# Criptografía
hmac          = "0.12"
sha1          = "0.10"
sha2          = "0.10"
aes           = { version = "0.8", features = ["hazmat"] }
pbkdf2        = "0.12"
crc32fast     = "1"

# Testing
criterion     = { version = "0.5", features = ["html_reports"] }
proptest      = "1"

# Build
bindgen       = "0.70"
tonic-build   = "0.12"

[profile.release]
opt-level     = 3
lto           = "fat"
codegen-units = 1
panic         = "abort"
strip         = true

[profile.bench]
opt-level     = 3
lto           = "thin"
debug         = true    # para flamegraph
```

---

## Scripts

### `scripts/setup_env.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

echo "=== RiftCrack: Setup del entorno ==="

# 1. NATS Server
if ! command -v nats-server &>/dev/null; then
    VERSION="v2.10.18"
    ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
    wget -qO /tmp/nats.tgz \
        "https://github.com/nats-io/nats-server/releases/download/${VERSION}/nats-server-${VERSION}-linux-${ARCH}.tar.gz"
    tar -xzf /tmp/nats.tgz -C /tmp
    sudo install -m 755 /tmp/nats-server-${VERSION}-linux-${ARCH}/nats-server /usr/local/bin/
    echo "  ✔ nats-server instalado"
fi

# 2. OpenCL ICD loader (para kernels GPU)
if ! dpkg -l ocl-icd-libopencl1 &>/dev/null; then
    sudo apt-get install -y ocl-icd-libopencl1 opencl-headers clinfo
    echo "  ✔ OpenCL ICD instalado"
fi

# 3. libhashcat.so (compilar desde fuente)
if [ ! -f /usr/local/lib/libhashcat.so ]; then
    echo "  Compilando hashcat (puede tomar 3-5 minutos)..."
    git clone --depth=1 https://github.com/hashcat/hashcat.git /tmp/hashcat_src
    cd /tmp/hashcat_src
    make -j"$(nproc)" shared
    sudo install -m 755 libhashcat.so /usr/local/lib/
    sudo install -m 644 include/hashcat.h /usr/local/include/
    sudo ldconfig
    cd -
    echo "  ✔ libhashcat.so instalado"
fi

# 4. Variables de entorno para build.rs
export HASHCAT_INCLUDE=/usr/local/include
export HASHCAT_LIB=/usr/local/lib

echo "=== Setup completo ==="
echo "Ejecuta: cargo build --release"
```

### `scripts/build_release.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

export HASHCAT_INCLUDE=/usr/local/include
export HASHCAT_LIB=/usr/local/lib

echo "=== Compilando RiftCrack en modo release ==="
cargo build --release --workspace 2>&1 | grep -E "(Compiling|Finished|error)"

echo "=== Tamaño del binario ==="
ls -lh target/release/riftcrack target/release/riftcrack-worker 2>/dev/null

# Strip adicional (el perfil ya tiene strip=true, pero double-check)
strip target/release/riftcrack target/release/riftcrack-worker 2>/dev/null || true

# Opcional: upx para máxima compresión (~40% del tamaño)
if command -v upx &>/dev/null; then
    upx --best --lzma target/release/riftcrack -o target/release/riftcrack.upx
    echo "=== Comprimido con UPX ==="
    ls -lh target/release/riftcrack.upx
fi

echo "=== Build completo ==="
```

### `scripts/deploy_node.sh`

```bash
#!/usr/bin/env bash
# Despliega riftcrack-worker en una máquina remota via SSH
set -euo pipefail

REMOTE_HOST="${1:?uso: deploy_node.sh <user@host> [<nats_url>]}"
NATS_URL="${2:-nats://coordinator:4222}"
BINARY="target/release/riftcrack-worker"

if [ ! -f "$BINARY" ]; then
    echo "Error: compila primero con build_release.sh"
    exit 1
fi

echo "=== Desplegando worker en $REMOTE_HOST ==="
scp "$BINARY" "${REMOTE_HOST}:/tmp/riftcrack-worker"
ssh "$REMOTE_HOST" "chmod +x /tmp/riftcrack-worker && \
    nohup /tmp/riftcrack-worker \
        --listen 0.0.0.0:7788 \
        --nats '${NATS_URL}' \
    > /tmp/riftcrack-worker.log 2>&1 &"

echo "  ✔ Worker iniciado en ${REMOTE_HOST}:7788"
echo "  Log: ${REMOTE_HOST}:/tmp/riftcrack-worker.log"
```

### `scripts/benchmark.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail

export HASHCAT_INCLUDE=/usr/local/include
export HASHCAT_LIB=/usr/local/lib

echo "=== Ejecutando benchmarks RiftCrack ==="

# Benchmark de velocidad de cracking por modo y motor
cargo bench --bench cracking_speed -- --output-format bencher 2>/dev/null

# Benchmark de overhead FFI vs subprocess
cargo bench --bench ffi_overhead

# Benchmark de checkpoint
cargo bench --bench checkpoint_roundtrip

# Benchmark de I/O de wordlists
cargo bench --bench wordlist_io

echo "=== Reportes HTML generados en target/criterion/ ==="
ls target/criterion/
```

---

## Métricas de Rendimiento Objetivo

### Velocidades de Cracking (candidatos/segundo)

| Formato         | Modo Hashcat | Motor                    | Hardware objetivo           | Velocidad objetivo |
| --------------- | ------------ | ------------------------ | --------------------------- | ------------------ |
| ZipCrypto       | 17200        | Rust SIMD AVX2           | AMD Ryzen 9 7900X (12c)     | ≥ 800 MH/s         |
| ZipCrypto       | 17200        | libhashcat FFI, RTX 4090 | NVIDIA RTX 4090 (16384 SMs) | ≥ 12,000 MH/s      |
| WinZip AES-256  | 13600        | Rust PBKDF2 batch        | AMD Ryzen 9 7900X (12c)     | ≥ 400 KH/s         |
| WinZip AES-256  | 13600        | libhashcat FFI, RTX 4090 | NVIDIA RTX 4090             | ≥ 4,500 KH/s       |
| RAR3            | 12500        | Rust PBKDF2-SHA1         | AMD Ryzen 9 7900X           | ≥ 200 KH/s         |
| RAR5            | 13000        | libhashcat FFI, RTX 4090 | NVIDIA RTX 4090             | ≥ 50 KH/s          |
| 7z AES-256      | 11600        | libhashcat FFI, RTX 4090 | NVIDIA RTX 4090             | ≥ 80 KH/s          |
| Known-Plaintext | —            | Rust puro (KP attack)    | AMD Ryzen 9 7900X           | ≤ 8 min/archivo    |

### Escalado Distribuido (NATS JetStream)

| Nodos      | Hardware por nodo       | Velocidad total objetivo | Eficiencia  |
| ---------- | ----------------------- | ------------------------ | ----------- |
| 1          | RTX 4090                | ~12,000 MH/s (ZipCrypto) | 100% (base) |
| 2          | 2× RTX 4090             | ≥ 23,500 MH/s            | ≥ 97.9%     |
| 4          | 4× RTX 4090             | ≥ 46,000 MH/s            | ≥ 95.8%     |
| 8          | 4× RTX 4090 + 4× A100   | ≥ 110,000 MH/s           | ≥ 94%       |
| 16 (cloud) | 16× A100 (AWS p4d.24xl) | ≥ 220,000 MH/s           | ≥ 91%       |

### Overhead del Sistema

| Operación                          | Objetivo   | Comparativa                    |
| ---------------------------------- | ---------- | ------------------------------ |
| libhashcat FFI call overhead       | < 1 µs     | subprocess: ~1–5 ms            |
| Checkpoint write (rkyv, ~4KB)      | < 2 ms     | JSON equivalente: ~15 ms       |
| Checkpoint resume (mmap zero-copy) | < 10 ms    | bincode deserialización: ~50ms |
| NATS publish latency (LAN)         | < 500 µs   | Redis LPUSH: ~1 ms             |
| NATS throughput (local)            | ≥ 5M msg/s | Redis Pub/Sub: ~200K/s         |
| Wordlist lectura io_uring (100 GB) | ≥ 3 GB/s   | tokio::fs::read: ~1.2 GB/s     |
| startup auto-tuner (CPU+GPU probe) | < 200 ms   | —                              |
| Worker gRPC reconnect tras caída   | < 5 s      | —                              |

---

## Integración con el Ecosistema del Workspace

RiftCrack se diseña para integrarse sin fricción con los otros proyectos del workspace:

| Dependencia externa                | Qué consume RiftCrack                                                                                              |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **PatternHunter** (`pcfg`)         | `pcfg_bridge.rs` importa `PcfgRanker` para el modo SmartMask; PCFG ordena candidatos por probabilidad              |
| **SmartGuess** (ONNX model)        | El modo Hybrid puede consumir el LSTM de SmartGuess via `ort` crate como fuente adicional de candidatos            |
| **UltraFastCrack** (`crypto-core`) | Los algoritmos SIMD de `crypto-core` de UltraFastCrack se reutilizan directamente en el `crypto-core` de RiftCrack |
| **Divide&Crack** (protocolo)       | RiftCrack expone la misma API gRPC que Divide&Crack; los workers son intercambiables                               |
| **ZIPDecryptor Pro** (GUI)         | ZIPDecryptor Pro puede lanzar `riftcrack attack --json` y parsear el ndjson output para mostrar en su GUI Tauri    |
