use anyhow::{bail, ensure, Context};
use shared::types::{ArchiveInfo, ArchiveFormat};
use std::{io::{Read, Seek, SeekFrom}, fs::File, path::Path};

// ─── Constantes ZIP ──────────────────────────────────────────────────────────

const LOCAL_FILE_HEADER_SIG: u32 = 0x04034B50;
const CENTRAL_DIR_SIG:       u32 = 0x02014B50;
const EOCD_SIG:              u32 = 0x06054B50;
const ZIP64_EOCD_SIG:        u32 = 0x06064B50;
const WINZIP_AES_EXTRA_ID:   u16 = 0x9901;

const FLAG_ENCRYPTED:       u16 = 0x0001;
const METHOD_STORED:        u16 = 0;
const METHOD_DEFLATE:       u16 = 8;
const METHOD_AES:           u16 = 99;

/// Información extraída de la cabecera de un archivo local ZIP.
#[derive(Debug)]
struct LocalFileEntry {
    version_needed:    u16,
    flags:             u16,
    compress_method:   u16,
    crc32:             u32,
    compressed_size:   u64,
    uncompressed_size: u64,
    file_name:         String,
    /// Datos del campo extra AES (solo si method == 99)
    aes_extra:         Option<AesExtraField>,
    /// Bytes del encryption header (primeros 12 bytes del payload)
    enc_header:        [u8; 12],
    /// PBKDF2 salt (AES), si aplica
    aes_salt:          Vec<u8>,
    /// PBKDF2 password verifier (2 bytes), si aplica
    aes_verifier:      [u8; 2],
}

/// Extra field WinZip AES (header ID 0x9901)
#[derive(Debug)]
struct AesExtraField {
    version:     u16,  // 1 = AE-1; 2 = AE-2
    vendor:      [u8; 2], // "AE"
    strength:    u8,   // 1=AES-128, 2=AES-192, 3=AES-256
    actual_method: u16,
}

/// Parsea un archivo ZIP y devuelve la primera entrada cifrada encontrada.
pub fn parse(path: &Path) -> anyhow::Result<ArchiveInfo> {
    let mut file = File::open(path)
        .with_context(|| format!("No se puede abrir {}", path.display()))?;

    let entry = find_first_encrypted_entry(&mut file)
        .context("No se encontró ninguna entrada cifrada en el ZIP")?;

    let format = detect_format(&entry);
    let hashcat_mode = super::hash_builder::mode_for_zip(&format);
    let hash_string = super::hash_builder::build_zip_hash(&entry, format, path)?;

    Ok(ArchiveInfo {
        path:         path.to_string_lossy().into_owned(),
        format,
        hash_string,
        hashcat_mode,
        file_name:    entry.file_name,
    })
}

fn find_first_encrypted_entry(f: &mut File) -> anyhow::Result<LocalFileEntry> {
    f.seek(SeekFrom::Start(0))?;
    loop {
        let sig = read_u32_le(f)?;
        match sig {
            LOCAL_FILE_HEADER_SIG => {
                let entry = read_local_file_header(f)?;
                if entry.flags & FLAG_ENCRYPTED != 0 {
                    return Ok(entry);
                }
                // Saltar el contenido
                f.seek(SeekFrom::Current(entry.compressed_size as i64))?;
            }
            CENTRAL_DIR_SIG | EOCD_SIG | ZIP64_EOCD_SIG => {
                bail!("Llegamos al directorio central sin encontrar entradas cifradas");
            }
            _ => bail!("Firma inesperada: 0x{:08X}", sig),
        }
    }
}

fn read_local_file_header(f: &mut File) -> anyhow::Result<LocalFileEntry> {
    let version_needed  = read_u16_le(f)?;
    let flags           = read_u16_le(f)?;
    let compress_method = read_u16_le(f)?;
    let _last_mod_time  = read_u16_le(f)?;
    let _last_mod_date  = read_u16_le(f)?;
    let crc32           = read_u32_le(f)?;
    let compressed_size = read_u32_le(f)? as u64;
    let uncompressed_size = read_u32_le(f)? as u64;
    let file_name_len   = read_u16_le(f)? as usize;
    let extra_len       = read_u16_le(f)? as usize;

    let mut name_buf = vec![0u8; file_name_len];
    f.read_exact(&mut name_buf)?;
    let file_name = String::from_utf8_lossy(&name_buf).into_owned();

    let mut extra_buf = vec![0u8; extra_len];
    f.read_exact(&mut extra_buf)?;

    let aes_extra = parse_extra_field_aes(&extra_buf);

    // Leer los primeros bytes del payload cifrado
    let mut enc_header = [0u8; 12];
    let mut aes_salt = Vec::new();
    let mut aes_verifier = [0u8; 2];

    if compress_method == METHOD_AES {
        if let Some(ref aes) = aes_extra {
            let salt_len = aes_salt_len(aes.strength);
            aes_salt = vec![0u8; salt_len];
            f.read_exact(&mut aes_salt)?;
            f.read_exact(&mut aes_verifier)?;
        }
    } else {
        f.read_exact(&mut enc_header)?;
        // retrocedemos para que compressed_size cuente desde el inicio del payload
        // (enc_header ya está contabilizado en compressed_size)
    }

    Ok(LocalFileEntry {
        version_needed,
        flags,
        compress_method,
        crc32,
        compressed_size,
        uncompressed_size,
        file_name,
        aes_extra,
        enc_header,
        aes_salt,
        aes_verifier,
    })
}

fn parse_extra_field_aes(extra: &[u8]) -> Option<AesExtraField> {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let id   = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if id == WINZIP_AES_EXTRA_ID && size >= 7 && pos + size <= extra.len() {
            let version  = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
            let vendor   = [extra[pos + 2], extra[pos + 3]];
            let strength = extra[pos + 4];
            let actual_method = u16::from_le_bytes([extra[pos + 5], extra[pos + 6]]);
            return Some(AesExtraField { version, vendor, strength, actual_method });
        }
        pos += size;
    }
    None
}

fn detect_format(entry: &LocalFileEntry) -> ArchiveFormat {
    if entry.compress_method == METHOD_AES {
        if let Some(ref aes) = entry.aes_extra {
            return match aes.strength {
                1 => ArchiveFormat::ZipAes128,
                _ => ArchiveFormat::ZipAes256,
            };
        }
    }
    ArchiveFormat::ZipCrypto
}

fn aes_salt_len(strength: u8) -> usize {
    match strength {
        1 => 8,   // AES-128
        2 => 12,  // AES-192
        _ => 16,  // AES-256
    }
}

// ─── Helpers para leer valores little-endian ─────────────────────────────────

fn read_u16_le(f: &mut File) -> anyhow::Result<u16> {
    let mut buf = [0u8; 2];
    f.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_le(f: &mut File) -> anyhow::Result<u32> {
    let mut buf = [0u8; 4];
    f.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

// ─── Re-exportación interna para hash_builder ────────────────────────────────

pub(crate) use self::LocalFileEntry as ZipEntry;
use shared::types::ArchiveFormat;
