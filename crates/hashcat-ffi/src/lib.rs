pub mod options;
pub mod session;
pub mod status;

// Bindings generados por bindgen (incluidos desde OUT_DIR)
#[allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code)]
mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use session::HashcatSession;
pub use options::HashcatOptions;
pub use status::HashcatStatus;

use thiserror::Error;

/// Error de la capa FFI de hashcat.
#[derive(Debug, Error)]
pub enum FfiError {
    #[error("No se pudo asignar el contexto hashcat")]
    ContextAlloc,

    #[error("hashcat_session_init retornó código {0}")]
    SessionInit(i32),

    #[error("hashcat_session_execute retornó código {0}")]
    SessionExecute(i32),

    #[error("String inválido para FFI: {0}")]
    NulString(#[from] std::ffi::NulError),
}

pub type Result<T> = std::result::Result<T, FfiError>;
