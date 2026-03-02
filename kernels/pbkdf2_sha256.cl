/*
 * RiftCrack — PBKDF2-SHA256 kernel
 * Usado para WinZip AES-256, RAR5 y 7z AES-256.
 *
 * Igual que pbkdf2_sha1.cl pero con SHA-256.
 * Para RAR5: salt_len=16, dk_len=32, iterations=32768 (-DITERATIONS=32768)
 * Para 7z:   iterations variables; usa el parámetro NumCyclesPower del header.
 */

#ifndef ITERATIONS
#define ITERATIONS 1000
#endif

#define SHA256_BLOCK  64
#define SHA256_DIGEST 32

__constant uint K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

inline uint rotr32(uint x, int n) { return (x >> n) | (x << (32 - n)); }

void sha256_block(uint* h, const uchar* block) {
    uint w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint)block[i*4]   << 24) | ((uint)block[i*4+1] << 16)
             | ((uint)block[i*4+2] <<  8) |  (uint)block[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15]>>3);
        uint s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19)  ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint S1  = rotr32(e,6)  ^ rotr32(e,11) ^ rotr32(e,25);
        uint ch  = (e & f) ^ (~e & g);
        uint t1  = hh + S1 + ch + K256[i] + w[i];
        uint S0  = rotr32(a,2)  ^ rotr32(a,13) ^ rotr32(a,22);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint t2  = S0 + maj;
        hh=g; g=f; f=e; e=d+t1;
        d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
    h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

void sha256(const uchar* msg, int msg_len, uchar* digest) {
    uint h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uchar block[SHA256_BLOCK];

    int blocks = msg_len / SHA256_BLOCK;
    for (int b = 0; b < blocks; b++) sha256_block(h, msg + b*SHA256_BLOCK);

    int rem = msg_len % SHA256_BLOCK;
    for (int i = 0; i < rem; i++) block[i] = msg[blocks*SHA256_BLOCK + i];
    block[rem] = 0x80;
    for (int i = rem+1; i < SHA256_BLOCK; i++) block[i] = 0;
    if (rem >= 55) {
        sha256_block(h, block);
        for (int i = 0; i < SHA256_BLOCK; i++) block[i] = 0;
    }
    ulong bits = (ulong)msg_len * 8;
    for (int i = 0; i < 8; i++) block[56+i] = (uchar)(bits >> (56 - i*8));
    sha256_block(h, block);

    for (int i = 0; i < 8; i++) {
        digest[i*4]   = (uchar)(h[i]>>24); digest[i*4+1] = (uchar)(h[i]>>16);
        digest[i*4+2] = (uchar)(h[i]>>8);  digest[i*4+3] = (uchar)(h[i]);
    }
}

void hmac_sha256(const uchar* key, int klen,
                 const uchar* data, int dlen,
                 uchar* out) {
    uchar ipad[SHA256_BLOCK], opad[SHA256_BLOCK], k[SHA256_DIGEST];
    if (klen > SHA256_BLOCK) { sha256(key, klen, k); key=k; klen=SHA256_DIGEST; }
    for (int i=0; i<SHA256_BLOCK; i++) {
        uchar kb = (i<klen)?key[i]:0;
        ipad[i]=kb^0x36; opad[i]=kb^0x5C;
    }
    uchar im[SHA256_BLOCK+256]; uchar inner[SHA256_DIGEST];
    for(int i=0;i<SHA256_BLOCK;i++) im[i]=ipad[i];
    for(int i=0;i<dlen;i++) im[SHA256_BLOCK+i]=data[i];
    sha256(im, SHA256_BLOCK+dlen, inner);

    uchar om[SHA256_BLOCK+SHA256_DIGEST];
    for(int i=0;i<SHA256_BLOCK;i++) om[i]=opad[i];
    for(int i=0;i<SHA256_DIGEST;i++) om[SHA256_BLOCK+i]=inner[i];
    sha256(om, SHA256_BLOCK+SHA256_DIGEST, out);
}

__kernel void pbkdf2_sha256(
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

    uchar salt_i[260];
    for (int i=0;i<salt_len;i++) salt_i[i]=salt[i];
    salt_i[salt_len]=0; salt_i[salt_len+1]=0;
    salt_i[salt_len+2]=0; salt_i[salt_len+3]=1;

    uchar u[SHA256_DIGEST], prev[SHA256_DIGEST], acc[SHA256_DIGEST];
    hmac_sha256(pwd,pwd_len,salt_i,salt_len+4,u);
    for(int i=0;i<SHA256_DIGEST;i++){acc[i]=u[i];prev[i]=u[i];}

    for(int iter=2;iter<=ITERATIONS;iter++){
        hmac_sha256(pwd,pwd_len,prev,SHA256_DIGEST,u);
        for(int i=0;i<SHA256_DIGEST;i++){acc[i]^=u[i];prev[i]=u[i];}
    }
    for(int i=0;i<dk_len;i++) dk[i]=acc[i];
}
