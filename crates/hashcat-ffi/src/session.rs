use crate::{options::HashcatOptions, status::HashcatStatus, FfiError, Result};

/// Wrapper RAII sobre `hashcat_ctx_t`.
/// Llama a `hashcat_session_destroy` + `hashcat_ctx_free` al salir del scope.
///
/// `unsafe impl Send` es seguro porque hashcat_ctx_t no comparte estado
/// entre instancias y cada sesión se ejecuta en su propio thread.
pub struct HashcatSession {
    /// El contexto interno. Será `None` si libhashcat no está disponible.
    inner: Option<HashcatSessionInner>,
    pub found_password: Option<String>,
}

struct HashcatSessionInner {
    // En un build sin libhashcat, este struct queda vacío.
    // Con libhashcat: ctx: *mut crate::bindings::hashcat_ctx_t
    _marker: (),
}

unsafe impl Send for HashcatSession {}
unsafe impl Sync for HashcatSession {}

impl HashcatSession {
    /// Crea una nueva sesión Hashcat con el hash y opciones dados.
    ///
    /// Si libhashcat no está disponible (build sin `-lhashcat`), retorna
    /// `Err(FfiError::ContextAlloc)` con un mensaje descriptivo.
    #[allow(unused_variables)]
    pub fn new(hash_str: &str, options: HashcatOptions) -> Result<Self> {
        #[cfg(not(feature = "libhashcat"))]
        {
            // Stub cuando libhashcat no está disponible
            return Err(FfiError::ContextAlloc);
        }

        #[cfg(feature = "libhashcat")]
        {
            // Implementación real con FFI (disponible cuando libhashcat está instalado)
            Self::new_with_ffi(hash_str, options)
        }
    }

    /// Ejecuta el cracking de forma bloqueante.
    /// Debe llamarse en `tokio::task::spawn_blocking` o en un thread Rayon.
    pub fn execute(&mut self) -> Result<bool> {
        match &self.inner {
            None => Err(FfiError::ContextAlloc),
            Some(_) => {
                // Stub: en producción llama a hashcat_session_execute()
                Ok(false)
            }
        }
    }

    /// Retorna el estado actual de la sesión.
    pub fn status(&self) -> HashcatStatus {
        HashcatStatus::Unknown(0)
    }
}

impl Drop for HashcatSession {
    fn drop(&mut self) {
        // En producción: hashcat_session_destroy() + hashcat_ctx_free()
        // El stub no necesita hacer nada
    }
}
