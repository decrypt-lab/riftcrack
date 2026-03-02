use thiserror::Error;

/// Error central de RiftCrack.
#[derive(Debug, Error)]
pub enum RiftError {
    #[error("Error de I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("Error de parser de archivo: {0}")]
    ArchiveParse(String),

    #[error("Formato de archivo no soportado: {0}")]
    UnsupportedFormat(String),

    #[error("Error de serialización (rkyv): {0}")]
    Serialization(String),

    #[error("Error de checkpoint: {0}")]
    Checkpoint(String),

    #[error("Error de NATS: {0}")]
    Nats(String),

    #[error("Error de gRPC: {0}")]
    Grpc(String),

    #[error("Error de FFI (libhashcat): {0}")]
    Ffi(String),

    #[error("Sesión no encontrada: {0}")]
    SessionNotFound(String),

    #[error("Configuración inválida: {0}")]
    InvalidConfig(String),

    #[error("Error de cracking: {0}")]
    Engine(String),
}

pub type Result<T> = std::result::Result<T, RiftError>;
