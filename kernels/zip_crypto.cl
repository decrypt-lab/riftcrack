/*
 * RiftCrack — ZipCrypto kernel
 * Verifica contraseñas ZipCrypto (PKZIP) en GPU.
 *
 * Un work-item por candidato. La versión del check byte se hace con el
 * header cifrado de 12 bytes; el byte 11 debe coincidir con el MSB del CRC.
 */

// CRC32 lookup table declarado como constante
__constant uint CRC32_TABLE[256] = {
    0x00000000, 0x77073096, 0xee0e612c, 0x990951ba,
    0x076dc419, 0x706af48f, 0xe963a535, 0x9e6495a3,
    0x0edb8832, 0x79dcb8a4, 0xe0d5e91b, 0x97d2d988,
    0x09b64c2b, 0x7eb17cbf, 0xe7b82d09, 0x90bf1cbb,
    // ... (tabla abreviada; en build real usar tabla completa de 256 entradas)
    // El build.rs puede inyectar la tabla completa o usar un generador.
};

typedef struct {
    uint k0;
    uint k1;
    uint k2;
} ZipKeys;

inline uint crc32_byte(uint crc, uchar b) {
    return (crc >> 8) ^ CRC32_TABLE[(crc ^ b) & 0xFF];
}

inline ZipKeys init_keys(const __global uchar* pwd, int pwd_len) {
    ZipKeys k = { 305419896u, 591751049u, 878082192u };
    for (int i = 0; i < pwd_len; i++) {
        k.k0 = crc32_byte(k.k0, pwd[i]);
        k.k1 = (k.k1 + (k.k0 & 0xFF)) * 134775813u + 1u;
        k.k2 = crc32_byte(k.k2, (uchar)(k.k1 >> 24));
    }
    return k;
}

inline uchar stream_byte(ZipKeys* k) {
    uint tmp = (k->k2 | 2u);
    uchar out = (uchar)((tmp * (tmp ^ 1u)) >> 8);
    k->k0 = crc32_byte(k->k0, out);
    k->k1 = (k->k1 + (k->k0 & 0xFF)) * 134775813u + 1u;
    k->k2 = crc32_byte(k->k2, (uchar)(k->k1 >> 24));
    return out;
}

/*
 * Kernel principal: cada work-item recibe un candidato de longitud fija
 * codificado como índice base-N sobre el charset.
 *
 * @param charset       Charset de bytes válidos
 * @param charset_len   Longitud del charset
 * @param pwd_len       Longitud de las contraseñas que se prueban
 * @param enc_header    12 bytes del header cifrado
 * @param check_byte    Byte de verificación (MSB del CRC32 del primer fichero)
 * @param base_index    Índice global de inicio del rango de este dispatch
 * @param found         Buffer de salida: [0] = flag, [1..pwd_len] = contraseña
 */
__kernel void zipcrypto_verify(
    __global const uchar* charset,
    int                   charset_len,
    int                   pwd_len,
    __global const uchar* enc_header,
    uchar                 check_byte,
    ulong                 base_index,
    __global uchar*       found
) {
    ulong gid = get_global_id(0) + base_index;

    // Decodificar índice → contraseña
    uchar pwd[16];
    ulong idx = gid;
    for (int i = pwd_len - 1; i >= 0; i--) {
        pwd[i] = charset[idx % charset_len];
        idx   /= charset_len;
    }

    // Inicializar y correr el stream de 12 bytes
    ZipKeys k = init_keys(pwd, pwd_len);
    uchar decrypted[12];
    for (int i = 0; i < 12; i++) {
        decrypted[i] = enc_header[i] ^ stream_byte(&k);
    }

    // Verificar check byte (byte 11)
    if (decrypted[11] == check_byte && !found[0]) {
        found[0] = 1;
        for (int i = 0; i < pwd_len; i++) {
            found[1 + i] = pwd[i];
        }
    }
}
