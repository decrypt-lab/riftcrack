/*
 * RiftCrack — PBKDF2-SHA1 kernel
 * Usado para WinZip AES-128 y RAR3.
 *
 * Implementación compacta de SHA1 + HMAC + PBKDF2 con 1000 iteraciones
 * (WinZip) o 131072 (RAR3) configurables via macro ITERATIONS.
 *
 * Nota: en hardware real se usa OpenCL 2.0 o compilación con -DITERATIONS=N.
 */

#ifndef ITERATIONS
#define ITERATIONS 1000
#endif

#define SHA1_BLOCK  64
#define SHA1_DIGEST 20

inline uint rotate_left(uint x, int n) {
    return (x << n) | (x >> (32 - n));
}

// SHA-1 sobre un bloque de 64 bytes ya paddeado (512 bits)
void sha1_block(uint* h, const uchar* block) {
    uint w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint)block[i*4]   << 24) | ((uint)block[i*4+1] << 16)
             | ((uint)block[i*4+2] <<  8) |  (uint)block[i*4+3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rotate_left(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }

    uint a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];

    for (int i = 0; i < 80; i++) {
        uint f, k;
        if (i < 20)       { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40)  { f = b ^ c ^ d;           k = 0x6ED9EBA1; }
        else if (i < 60)  { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else              { f = b ^ c ^ d;           k = 0xCA62C1D6; }

        uint tmp = rotate_left(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotate_left(b, 30); b = a; a = tmp;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void sha1(const uchar* msg, int msg_len, uchar* digest) {
    uint h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    uchar block[SHA1_BLOCK];

    int blocks = (msg_len / SHA1_BLOCK);
    for (int b = 0; b < blocks; b++) {
        sha1_block(h, msg + b * SHA1_BLOCK);
    }

    // Bloque final con padding
    int rem = msg_len % SHA1_BLOCK;
    for (int i = 0; i < rem; i++) block[i] = msg[blocks * SHA1_BLOCK + i];
    block[rem] = 0x80;
    for (int i = rem + 1; i < SHA1_BLOCK; i++) block[i] = 0;
    if (rem >= 55) {
        sha1_block(h, block);
        for (int i = 0; i < SHA1_BLOCK; i++) block[i] = 0;
    }
    ulong bit_len = (ulong)msg_len * 8;
    for (int i = 0; i < 8; i++) block[56 + i] = (uchar)(bit_len >> (56 - i*8));
    sha1_block(h, block);

    for (int i = 0; i < 5; i++) {
        digest[i*4]   = (uchar)(h[i] >> 24);
        digest[i*4+1] = (uchar)(h[i] >> 16);
        digest[i*4+2] = (uchar)(h[i] >>  8);
        digest[i*4+3] = (uchar)(h[i]);
    }
}

void hmac_sha1(const uchar* key, int klen,
               const uchar* data, int dlen,
               uchar* out) {
    uchar ipad[SHA1_BLOCK], opad[SHA1_BLOCK];
    uchar k[SHA1_DIGEST];

    if (klen > SHA1_BLOCK) {
        sha1(key, klen, k);
        key = k; klen = SHA1_DIGEST;
    }
    for (int i = 0; i < SHA1_BLOCK; i++) {
        uchar kb = (i < klen) ? key[i] : 0;
        ipad[i] = kb ^ 0x36;
        opad[i] = kb ^ 0x5C;
    }

    // Inner hash: SHA1(ipad || data)
    uchar inner_msg[SHA1_BLOCK + 256];
    for (int i = 0; i < SHA1_BLOCK; i++) inner_msg[i] = ipad[i];
    for (int i = 0; i < dlen; i++)       inner_msg[SHA1_BLOCK + i] = data[i];
    uchar inner[SHA1_DIGEST];
    sha1(inner_msg, SHA1_BLOCK + dlen, inner);

    // Outer hash: SHA1(opad || inner)
    uchar outer_msg[SHA1_BLOCK + SHA1_DIGEST];
    for (int i = 0; i < SHA1_BLOCK; i++)   outer_msg[i] = opad[i];
    for (int i = 0; i < SHA1_DIGEST; i++)  outer_msg[SHA1_BLOCK + i] = inner[i];
    sha1(outer_msg, SHA1_BLOCK + SHA1_DIGEST, out);
}

/*
 * PBKDF2-SHA1 kernel
 * @param passwords    Candidatos concatenados, cada uno de pwd_len bytes
 * @param pwd_len      Longitud de cada contraseña
 * @param salt         Salt fija para todos los candidatos
 * @param salt_len     Longitud de la salt
 * @param dk_len       Longitud del DK derivado (≤ 20 bytes para SHA1)
 * @param results      Buffer de salida: dk_len bytes por candidato
 */
__kernel void pbkdf2_sha1(
    __global const uchar* passwords,
    int                   pwd_len,
    __global const uchar* salt,
    int                   salt_len,
    int                   dk_len,
    __global uchar*       results
) {
    int gid = get_global_id(0);
    const uchar* pwd = passwords + gid * pwd_len;
    uchar*       dk  = results   + gid * dk_len;

    // U1 = HMAC-SHA1(password, salt || INT(1))
    uchar salt_i[260];
    for (int i = 0; i < salt_len; i++) salt_i[i] = salt[i];
    salt_i[salt_len]   = 0; salt_i[salt_len+1] = 0;
    salt_i[salt_len+2] = 0; salt_i[salt_len+3] = 1;

    uchar u[SHA1_DIGEST], prev[SHA1_DIGEST], acc[SHA1_DIGEST];
    hmac_sha1(pwd, pwd_len, salt_i, salt_len + 4, u);
    for (int i = 0; i < SHA1_DIGEST; i++) { acc[i] = u[i]; prev[i] = u[i]; }

    // Iteraciones 2..ITERATIONS
    for (int iter = 2; iter <= ITERATIONS; iter++) {
        hmac_sha1(pwd, pwd_len, prev, SHA1_DIGEST, u);
        for (int i = 0; i < SHA1_DIGEST; i++) { acc[i] ^= u[i]; prev[i] = u[i]; }
    }

    for (int i = 0; i < dk_len; i++) dk[i] = acc[i];
}
