use std::{env, path::PathBuf};

fn main() {
    // Requiere HASHCAT_INCLUDE y HASHCAT_LIB (seteados por setup_env.sh)
    let include = env::var("HASHCAT_INCLUDE")
        .unwrap_or_else(|_| "/usr/local/include".to_string());
    let lib = env::var("HASHCAT_LIB")
        .unwrap_or_else(|_| "/usr/local/lib".to_string());

    let header = format!("{}/hashcat.h", include);

    // Solo intentar generar bindings si el header existe
    if !std::path::Path::new(&header).exists() {
        // Generar un bindings.rs stub para que el crate compile sin libhashcat
        let out = PathBuf::from(env::var("OUT_DIR").unwrap());
        std::fs::write(
            out.join("bindings.rs"),
            "// libhashcat no encontrado — FFI deshabilitado\n",
        )
        .unwrap();
        println!("cargo:warning=libhashcat no encontrado en {}. FFI deshabilitado.", include);
        return;
    }

    let bindings = bindgen::Builder::default()
        .header(&header)
        .clang_arg(format!("-I{}", include))
        // Incluir solo las funciones necesarias para reducir el tamaño de bindings.rs
        .allowlist_function("hashcat_ctx_new")
        .allowlist_function("hashcat_ctx_free")
        .allowlist_function("hashcat_session_init")
        .allowlist_function("hashcat_session_execute")
        .allowlist_function("hashcat_session_destroy")
        .allowlist_function("hashcat_get_status")
        .allowlist_type("hashcat_ctx_t")
        .allowlist_type("hashcat_user_options_t")
        .allowlist_type("HASHCAT_STATUS")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("bindgen falló al generar bindings de hashcat.h");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("No se pudo escribir bindings.rs");

    println!("cargo:rustc-link-search=native={}", lib);
    println!("cargo:rustc-link-lib=dylib=hashcat");
    println!("cargo:rerun-if-env-changed=HASHCAT_INCLUDE");
    println!("cargo:rerun-if-env-changed=HASHCAT_LIB");
}
