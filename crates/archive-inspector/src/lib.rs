pub mod hash_builder;
pub mod rar_parser;
pub mod sevenz_parser;
pub mod zip_parser;

use shared::types::ArchiveInfo;
use std::path::Path;
use anyhow::Context;

/// Inspecciona un archivo cifrado y extrae la información necesaria para el cracking.
pub fn inspect_archive(path: &Path) -> anyhow::Result<ArchiveInfo> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "zip" => zip_parser::parse(path).context("ZIP parse failed"),
        "rar" => rar_parser::parse(path).context("RAR parse failed"),
        "7z"  => sevenz_parser::parse(path).context("7z parse failed"),
        other => anyhow::bail!("Formato no soportado: .{}", other),
    }
}
