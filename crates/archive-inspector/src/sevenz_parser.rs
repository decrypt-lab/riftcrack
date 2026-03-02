use anyhow::{bail, Context};
use shared::types::{ArchiveFormat, ArchiveInfo};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

// 7z signature: 7 bytes
const SEVENZ_SIG: &[u8] = b"7z\xBC\xAF\x27\x1C";

/// Parsea un archivo 7z cifrado y extrae el hash para Hashcat -m 11600.
pub fn parse(path: &Path) -> anyhow::Result<ArchiveInfo> {
    let mut file =
        File::open(path).with_context(|| format!("No se puede abrir {}", path.display()))?;

    let mut sig = [0u8; 6];
    file.read_exact(&mut sig)?;
    if sig != SEVENZ_SIG[..6] {
        bail!("Firma 7z no reconocida");
    }

    // Major/minor version (2 bytes)
    let _major = read_u8(&mut file)?;
    let _minor = read_u8(&mut file)?;

    // CRC del Start Header (4 bytes)
    let _start_crc = read_u32_le(&mut file)?;

    // Next header offset (8 bytes) + size (8 bytes) + crc (4 bytes)
    let next_hdr_offset = read_u64_le(&mut file)?;
    let next_hdr_size   = read_u64_le(&mut file)?;
    let _next_hdr_crc   = read_u32_le(&mut file)?;

    // Buscar el header de datos cifrado; offset desde el final del start header (32 bytes)
    let start_header_end: u64 = 32;
    file.seek(SeekFrom::Start(start_header_end + next_hdr_offset))?;

    let mut header_buf = vec![0u8; next_hdr_size.min(4096) as usize];
    file.read_exact(&mut header_buf)?;

    // Extraer salt e IV del header de encriptación 7z
    let (salt, iv, iterations, data_crc) =
        extract_7z_encryption_params(&header_buf)
        .context("No se encontraron parámetros de cifrado AES en el 7z")?;

    // Formato Hashcat -m 11600:
    // $7z$<data_len>$<iterations>$<salt_len>$<salt_hex>$<iv_hex>$<data_crc>$<data_hex>
    let data_hex = hex(&header_buf[..header_buf.len().min(32)]);
    let hash = format!(
        "$7z$2${}${}${}${}${}",
        iterations,
        hex(&salt),
        hex(&iv),
        data_crc,
        data_hex,
    );

    Ok(ArchiveInfo {
        path:        path.to_string_lossy().into_owned(),
        format:      ArchiveFormat::SevenZ,
        hash_string: hash,
        hashcat_mode: 11600,
        file_name:   path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
    })
}

/// Extrae salt (16 bytes), IV (16 bytes), iterations y CRC de los datos del header.
fn extract_7z_encryption_params(
    data: &[u8],
) -> Option<([u8; 16], [u8; 16], u32, u32)> {
    // Buscar el byte de propiedad kEncryption (0x06) en el header binario 7z
    // Implementación simplificada: scannea buscando el patrón AES-256 property
    let mut pos = 0;
    while pos + 34 < data.len() {
        if data[pos] == 0x06 {
            // Posible inicio de bloque AES; extraer parámetros
            let num_cycles_power = data.get(pos + 1).copied().unwrap_or(19);
            let iterations = 1u32 << num_cycles_power;
            let salt_len = data.get(pos + 2).copied().unwrap_or(0) as usize;
            let iv_len   = data.get(pos + 3).copied().unwrap_or(0) as usize;
            if salt_len == 16 && iv_len == 16 && pos + 4 + 32 <= data.len() {
                let mut salt = [0u8; 16];
                let mut iv   = [0u8; 16];
                salt.copy_from_slice(&data[pos + 4..pos + 20]);
                iv.copy_from_slice(&data[pos + 20..pos + 36]);
                let crc = crc32_of(&data[pos..]);
                return Some((salt, iv, iterations, crc));
            }
        }
        pos += 1;
    }
    None
}

fn crc32_of(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn read_u8(f: &mut File) -> anyhow::Result<u8> {
    let mut buf = [0u8; 1];
    f.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u32_le(f: &mut File) -> anyhow::Result<u32> {
    let mut buf = [0u8; 4];
    f.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64_le(f: &mut File) -> anyhow::Result<u64> {
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}
