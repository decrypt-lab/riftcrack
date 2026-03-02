use anyhow::{bail, Context};
use shared::types::{ArchiveFormat, ArchiveInfo};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

// RAR3: Rar!\x1a\x07\x00   RAR5: Rar!\x1a\x07\x01\x00
const RAR3_MAGIC: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// Parsea un archivo RAR (3 o 5) y devuelve los datos de hash para Hashcat.
pub fn parse(path: &Path) -> anyhow::Result<ArchiveInfo> {
    let mut file =
        File::open(path).with_context(|| format!("No se puede abrir {}", path.display()))?;

    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;

    if magic.starts_with(RAR5_MAGIC) {
        parse_rar5(path, &mut file)
    } else if magic.starts_with(RAR3_MAGIC) {
        parse_rar3(path, &mut file)
    } else {
        bail!("Firma RAR no reconocida")
    }
}

// ─── RAR5 ────────────────────────────────────────────────────────────────────

fn parse_rar5(path: &Path, f: &mut File) -> anyhow::Result<ArchiveInfo> {
    // Leer archive encryption header: type 0x04
    // Formato mínimo para extraer el hash compatible con Hashcat -m 13000
    let mut header_crc = [0u8; 4];
    f.read_exact(&mut header_crc)?;

    // Leer vint (variable-length int) para el tamaño del header
    let _header_size = read_vint(f)?;
    let header_type = read_vint(f)?;

    ensure_rar5_encrypt(header_type)?;

    let _flags    = read_vint(f)?;
    let iterations_log = read_u8(f)?;
    let mut salt = [0u8; 16];
    f.read_exact(&mut salt)?;
    let mut iv = [0u8; 16];
    f.read_exact(&mut iv)?;
    let mut check = [0u8; 8];
    f.read_exact(&mut check)?;

    // Formato Hashcat -m 13000: $rar5$16$<salt_hex>$<iter>$8$<check_hex>
    let hash = format!(
        "$rar5$16${}${}$8${}",
        hex(&salt),
        iterations_log,
        hex(&check)
    );

    Ok(ArchiveInfo {
        path:        path.to_string_lossy().into_owned(),
        format:      ArchiveFormat::Rar5,
        hash_string: hash,
        hashcat_mode: 13000,
        file_name:   path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
    })
}

fn ensure_rar5_encrypt(header_type: u64) -> anyhow::Result<()> {
    // Tipo 0x04 = archive encryption header
    if header_type != 0x04 {
        bail!("RAR5: no se encontró el bloque de cifrado del archivo (tipo 0x{:02X})", header_type);
    }
    Ok(())
}

fn read_vint(f: &mut File) -> anyhow::Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = read_u8(f)?;
        value |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
        if shift >= 63 {
            bail!("vint demasiado largo");
        }
    }
    Ok(value)
}

// ─── RAR3 ────────────────────────────────────────────────────────────────────

fn parse_rar3(path: &Path, f: &mut File) -> anyhow::Result<ArchiveInfo> {
    // Buscar el bloque de cabecera de archivo con cifrado
    // Block types: 0x74 = file header, 0x73 = archive header
    loop {
        let _head_crc  = read_u16_le(f)?;
        let head_type  = read_u8(f)?;
        let head_flags = read_u16_le(f)?;
        let head_size  = read_u16_le(f)? as i64;

        const HAS_PASSWORD: u16 = 0x0004;
        const FILE_BLOCK: u8 = 0x74;

        if head_type == FILE_BLOCK && head_flags & HAS_PASSWORD != 0 {
            return build_rar3_hash(path, f);
        }

        // Saltar este bloque
        let remaining = head_size - 7; // ya leímos 7 bytes (crc+type+flags+size)
        if remaining > 0 {
            f.seek(SeekFrom::Current(remaining))?;
        }
    }
}

fn build_rar3_hash(path: &Path, f: &mut File) -> anyhow::Result<ArchiveInfo> {
    // Posición actual = después de los primeros 7 bytes del file header
    // Campos del file header RAR3:
    // pack_size(4), unpack_size(4), host_os(1), file_crc(4), ftime(4),
    // unpack_ver(1), method(1), name_size(2), attr(4)
    let _pack_size   = read_u32_le(f)?;
    let _unpack_size = read_u32_le(f)?;
    let _host_os     = read_u8(f)?;
    let file_crc     = read_u32_le(f)?;
    let _ftime       = read_u32_le(f)?;
    let _unpack_ver  = read_u8(f)?;
    let _method      = read_u8(f)?;
    let name_size    = read_u16_le(f)? as usize;
    let _attr        = read_u32_le(f)?;

    // Salt para RAR3: 8 bytes después del nombre
    let mut name_buf = vec![0u8; name_size];
    f.read_exact(&mut name_buf)?;
    let file_name = String::from_utf8_lossy(&name_buf).into_owned();

    let mut salt = [0u8; 8];
    f.read_exact(&mut salt)?;

    // Encryption header RAR3: 16 bytes
    let mut enc_header = [0u8; 16];
    f.read_exact(&mut enc_header)?;

    // Formato Hashcat -m 12500: $RAR3$*1*<salt_hex>*<crc32_hex>*<enc_data_hex>
    let hash = format!(
        "$RAR3$*1*{}*{:08x}*{}",
        hex(&salt),
        file_crc,
        hex(&enc_header)
    );

    Ok(ArchiveInfo {
        path:        path.to_string_lossy().into_owned(),
        format:      ArchiveFormat::Rar3,
        hash_string: hash,
        hashcat_mode: 12500,
        file_name,
    })
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn read_u8(f: &mut File) -> anyhow::Result<u8> {
    let mut buf = [0u8; 1];
    f.read_exact(&mut buf)?;
    Ok(buf[0])
}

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
