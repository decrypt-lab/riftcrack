use anyhow::bail;
use shared::types::ArchiveFormat;
use std::path::Path;

use crate::zip_parser::LocalFileEntry;

/// Devuelve el modo Hashcat correspondiente a un formato ZIP.
pub fn mode_for_zip(format: &ArchiveFormat) -> u32 {
    match format {
        ArchiveFormat::ZipCrypto => 17200,
        ArchiveFormat::ZipAes128 => 13600,
        ArchiveFormat::ZipAes256 => 13600,
        _ => 0,
    }
}

/// Construye la cadena de hash en formato Hashcat para una entrada ZIP cifrada.
pub(crate) fn build_zip_hash(
    entry: &LocalFileEntry,
    format: ArchiveFormat,
    path: &Path,
) -> anyhow::Result<String> {
    match format {
        ArchiveFormat::ZipCrypto => build_zipcrypto_hash(entry, path),
        ArchiveFormat::ZipAes128 | ArchiveFormat::ZipAes256 => build_winzip_aes_hash(entry, path),
        other => bail!("build_zip_hash: formato no ZIP: {:?}", other),
    }
}

/// Formato: $pkzip2$1*1*2*0*<comp_len>*<unc_crc>*0*1*8*<enc_header_hex>*$/pkzip2$
fn build_zipcrypto_hash(entry: &LocalFileEntry, path: &Path) -> anyhow::Result<String> {
    let enc_hex = hex(&entry.enc_header);
    let hash = format!(
        "$pkzip2$1*1*2*0*{:x}*{:08x}*0*1*8*{}*$/pkzip2$",
        entry.compressed_size,
        entry.crc32,
        enc_hex,
    );
    Ok(hash)
}

/// Formato: $zip2$*0*3*0*<salt_hex>*<verifier_hex>*<data_hex>*$/zip2$
fn build_winzip_aes_hash(entry: &LocalFileEntry, path: &Path) -> anyhow::Result<String> {
    if entry.aes_salt.is_empty() {
        bail!("AES ZIP sin salt — archivo posiblemente truncado");
    }
    let mode = match entry.aes_extra.as_ref().map(|a| a.strength) {
        Some(1) => 1, // AES-128
        Some(3) => 3, // AES-256
        _       => 3,
    };

    let hash = format!(
        "$zip2$*0*{}*0*{}*{}*0*$/zip2$",
        mode,
        hex(&entry.aes_salt),
        hex(&entry.aes_verifier),
    );
    Ok(hash)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}
