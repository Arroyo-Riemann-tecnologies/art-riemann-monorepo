#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const uint64_t SPONGE_IV_16[16] = {
    0x9e3779b97f4a7c15ULL, 0xb7e151628aed2a6bULL, 0x243f6a8885a308d3ULL, 0x6a09e667f3bcc908ULL,
    0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0x93c467e37db0c7a4ULL, 0xb17217f7d1cf79acULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
    0x5be0cd19137e2179ULL, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL
};
static const uint64_t GOLDEN_HEX = 0x9e3779b97f4a7c15ULL;
static const uint64_t P1 = 0xbf58476d1ce4e5b9ULL;
static const uint64_t P2 = 0x94d049bb133111ebULL;
static const int8_t   MU_16[17] = {0, 1, -1, -1, 0, -1, 1, -1, 0, 0, 1, -1, 0, -1, 1, 1, 0};

static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline uint64_t load_le64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) { v |= ((uint64_t)p[i]) << (i * 8); }
    return v;
}
static inline void store_le64(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) { p[i] = (unsigned char)((v >> (i * 8)) & 0xFFU); }
}
static inline int ct_eq(const unsigned char *a, const unsigned char *b, size_t n) {
    volatile unsigned char d = 0;
    for (size_t i = 0; i < n; i++) { d |= (unsigned char)(a[i] ^ b[i]); }
    return d == 0;
}
static inline void mix4(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a += *b ^ rc; *d = rotl64(*d ^ *a, 32);
    *c += *d;      *b = rotl64(*b ^ *c, 24);
    *a = (*a + *b) * P1; *a ^= (*a >> 31); *d = rotl64(*d ^ *a, 16);
    *c = (*c + *d) * P2; *c ^= (*c >> 29); *b = rotl64(*b ^ *c, 7);
}
static void perm24(uint64_t s[16], uint64_t dom) {
    for (unsigned int r = 0; r < 24; r++) {
        uint64_t rc0 = dom ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 1U));
        uint64_t rc1 = dom ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 2U));
        uint64_t rc2 = dom ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 3U));
        uint64_t rc3 = dom ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 4U));
        mix4(&s[0], &s[4], &s[8],  &s[12], rc0); mix4(&s[1], &s[5], &s[9],  &s[13], rc1);
        mix4(&s[2], &s[6], &s[10], &s[14], rc2); mix4(&s[3], &s[7], &s[11], &s[15], rc3);
        mix4(&s[0], &s[5], &s[10], &s[15], rotl64(rc0, 19)); mix4(&s[1], &s[6], &s[11], &s[12], rotl64(rc1, 29));
        mix4(&s[2], &s[7], &s[8],  &s[13], rotl64(rc2, 37)); mix4(&s[3], &s[4], &s[9],  &s[14], rotl64(rc3, 47));
        uint64_t r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
        s[0]=s[4]; s[1]=s[5]; s[2]=s[6]; s[3]=s[7]; s[4]=s[8]; s[5]=s[9]; s[6]=s[10]; s[7]=s[11];
        s[8]=s[12]; s[9]=s[13]; s[10]=s[14]; s[11]=s[15]; s[12]=r0; s[13]=r1; s[14]=r2; s[15]=r3;
    }
}

typedef struct { uint64_t s[16], tot, blk, dom; unsigned char buf[64]; size_t bl; } sp_t;

static void sp_init(sp_t *c, uint64_t d) {
    memcpy(c->s, SPONGE_IV_16, sizeof(c->s));
    c->s[12] ^= d; c->s[15] ^= rotl64(d, 31) ^ GOLDEN_HEX;
    memset(c->buf, 0, 64); c->bl = 0; c->tot = 0; c->blk = 0; c->dom = d;
}
static void sp_blk(sp_t *c, const unsigned char b[64]) {
    for (int i = 0; i < 8; i++) { c->s[i] ^= load_le64(b + (size_t)i * 8U); }
    perm24(c->s, c->dom ^ c->blk++);
}
static void sp_abs(sp_t *c, const unsigned char *p, size_t l) {
    c->tot += (uint64_t)l;
    if (c->bl > 0) {
        size_t t = (64U - c->bl < l) ? (64U - c->bl) : l;
        memcpy(c->buf + c->bl, p, t); c->bl += t; p += t; l -= t;
        if (c->bl == 64U) { sp_blk(c, c->buf); c->bl = 0; }
    }
    while (l >= 64U) { sp_blk(c, p); p += 64; l -= 64; }
    if (l > 0) { memcpy(c->buf, p, l); c->bl = l; }
}
static void sp_fr(sp_t *c, const unsigned char *p, size_t l) {
    unsigned char lb[8];
    store_le64(lb, (uint64_t)l);
    sp_abs(c, lb, 8);
    if (p && l > 0) { sp_abs(c, p, l); }
}
static void sp_fin(sp_t *c, uint64_t mb) {
    memset(c->buf + c->bl, 0, 64U - c->bl);
    c->buf[c->bl] = 0x80; c->buf[63] ^= 0x01;
    c->s[13] ^= c->tot * GOLDEN_HEX;
    sp_blk(c, c->buf); c->bl = 0;
    if (c->blk < mb) {
        uint64_t dm[16]; memcpy(dm, SPONGE_IV_16, sizeof(dm));
        for (uint64_t b = c->blk; b < mb; b++) { perm24(dm, c->dom ^ b); }
    }
}
static void sp_sq(sp_t *c, unsigned char *out, size_t n) {
    size_t off = 0; uint64_t ctr = 0;
    while (off < n) {
        unsigned char blk[64];
        for (int i = 0; i < 8; i++) { store_le64(blk + (size_t)i * 8U, c->s[i] ^ rotl64(c->s[i + 8], 29)); }
        size_t t = (n - off < 64U) ? (n - off) : 64U;
        memcpy(out + off, blk, t); off += t;
        if (off < n) { ctr++; perm24(c->s, c->dom ^ 0x53515545455A4500ULL ^ ctr); }
    }
}
static void w20_fwd(const unsigned char in[128], unsigned char out[128]) {
    uint64_t x[16], y[16];
    for (int i = 0; i < 16; i++) { x[i] = load_le64(in + (size_t)i * 8U); }
    for (int m = 1; m <= 16; m++) {
        uint64_t acc = 0;
        for (int k = 1; k <= m; k++) { acc += (uint64_t)(m / k) * x[k - 1]; }
        y[m - 1] = acc;
    }
    for (int i = 0; i < 16; i++) { store_le64(out + (size_t)i * 8U, y[i]); }
}
static void w20_inv(const unsigned char in[128], unsigned char out[128]) {
    uint64_t y[16], x[16];
    for (int i = 0; i < 16; i++) { y[i] = load_le64(in + (size_t)i * 8U); }
    for (int k = 1; k <= 16; k++) {
        uint64_t acc = 0;
        for (int r = 1; r <= k; r++) {
            int64_t c = 0;
            if (k % r == 0) { c += MU_16[k / r]; }
            if (k % (r + 1) == 0) { c -= MU_16[k / (r + 1)]; }
            acc += (uint64_t)c * y[r - 1];
        }
        x[k - 1] = acc;
    }
    for (int i = 0; i < 16; i++) { store_le64(out + (size_t)i * 8U, x[i]); }
}
static void blok_enc(const unsigned char *pt, size_t pl, const unsigned char k[32],
                     const unsigned char *aad, size_t al, const unsigned char nc[16],
                     unsigned char ct[4096], unsigned char mac[32]) {
    unsigned char fr[4096], df[4096], ks[4096];
    memset(fr, 0, sizeof(fr));
    fr[0] = (unsigned char)(pl & 0xFFU);
    fr[1] = (unsigned char)((pl >> 8) & 0xFFU);
    if (pl > 0) { memcpy(fr + 2, pt, pl); }
    for (size_t b = 0; b < 4096; b += 128) { w20_fwd(fr + b, df + b); }
    sp_t e; sp_init(&e, 0x424C4F4B5636454EULL); sp_fr(&e, k, 32); sp_fr(&e, nc, 16); sp_fin(&e, 2); sp_sq(&e, ks, 4096);
    for (size_t i = 0; i < 4096; i++) { ct[i] = (unsigned char)(df[i] ^ ks[i]); }
    sp_t m; sp_init(&m, 0x424C4F4B56364D41ULL); sp_fr(&m, k, 32); sp_fr(&m, aad, al); sp_fr(&m, nc, 16); sp_fr(&m, ct, 4096); sp_fin(&m, 64); sp_sq(&m, mac, 32);
}
static int blok_dec(const unsigned char ct[4096], const unsigned char mac[32], const unsigned char k[32],
                    const unsigned char *aad, size_t al, const unsigned char nc[16],
                    unsigned char pt[4094], size_t *pl_out) {
    unsigned char mc[32];
    sp_t m; sp_init(&m, 0x424C4F4B56364D41ULL); sp_fr(&m, k, 32); sp_fr(&m, aad, al); sp_fr(&m, nc, 16); sp_fr(&m, ct, 4096); sp_fin(&m, 64); sp_sq(&m, mc, 32);
    if (!ct_eq(mc, mac, 32)) { return 0; }
    unsigned char ks[4096], df[4096], fr[4096];
    sp_t e; sp_init(&e, 0x424C4F4B5636454EULL); sp_fr(&e, k, 32); sp_fr(&e, nc, 16); sp_fin(&e, 2); sp_sq(&e, ks, 4096);
    for (size_t i = 0; i < 4096; i++) { df[i] = (unsigned char)(ct[i] ^ ks[i]); }
    for (size_t b = 0; b < 4096; b += 128) { w20_inv(df + b, fr + b); }
    size_t pl = (size_t)fr[0] | ((size_t)fr[1] << 8);
    if (pl > 4094U) { return 0; }
    if (pl > 0) { memcpy(pt, fr + 2, pl); }
    *pl_out = pl;
    return 1;
}
static int hex_dec(const char *h, unsigned char *o, size_t cap) {
    size_t n = strlen(h);
    if (n % 2U != 0 || n / 2U > cap) { return -1; }
    for (size_t i = 0; i < n / 2U; i++) {
        unsigned int v = 0;
        if (sscanf(h + i * 2U, "%2x", &v) != 1) { return -1; }
        o[i] = (unsigned char)v;
    }
    return (int)(n / 2U);
}
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "self-test") == 0) {
        const unsigned char k[32]  = "ART_TIER3_SELFTEST_KEY_32_BYTES!";
        const unsigned char nc[16] = "ART_BLOK_CHAL_V6";
        const unsigned char aad[]  = "ART_SELFTEST_AAD";
        const unsigned char msg[]  = "ART\0BINARY\xffTEST_W20_AEAD";
        unsigned char ct[4096], mac[32], pt[4094];
        size_t pl = 0;
        blok_enc(msg, sizeof(msg) - 1U, k, aad, sizeof(aad) - 1U, nc, ct, mac);
        int ok1 = blok_dec(ct, mac, k, aad, sizeof(aad) - 1U, nc, pt, &pl);
        int eq  = (pl == sizeof(msg) - 1U && memcmp(pt, msg, pl) == 0);
        int w20_ok = 1;
        uint64_t prng = 0x20261203CAFEBABEULL;
        for (int t = 0; t < 1000; t++) {
            unsigned char b_in[128], b_fw[128], b_bk[128];
            for (int j = 0; j < 16; j++) {
                prng += 0x9e3779b97f4a7c15ULL;
                uint64_t z = (prng ^ (prng >> 30)) * 0xbf58476d1ce4e5b9ULL;
                z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
                store_le64(b_in + (size_t)j * 8U, z ^ (z >> 31));
            }
            w20_fwd(b_in, b_fw); w20_inv(b_fw, b_bk);
            if (memcmp(b_in, b_bk, 128) != 0) { w20_ok = 0; break; }
        }
        unsigned char ct_t[4096], mac_t[32], nc_t[16], aad_t[16];
        memcpy(ct_t, ct, 4096); ct_t[100] ^= 1;
        int rej_ct  = !blok_dec(ct_t, mac, k, aad, sizeof(aad) - 1U, nc, pt, &pl);
        memcpy(mac_t, mac, 32); mac_t[31] ^= 1;
        int rej_mac = !blok_dec(ct, mac_t, k, aad, sizeof(aad) - 1U, nc, pt, &pl);
        memcpy(nc_t, nc, 16); nc_t[0] ^= 1;
        int rej_nc  = !blok_dec(ct, mac, k, aad, sizeof(aad) - 1U, nc_t, pt, &pl);
        memcpy(aad_t, aad, 16); aad_t[0] ^= 1;
        int rej_aad = !blok_dec(ct, mac, k, aad_t, 16, nc, pt, &pl);
        int all_pass = ok1 && eq && w20_ok && rej_ct && rej_mac && rej_nc && rej_aad;
        printf("BLOK-AEAD V6 + W20 SELF-TEST: enc/dec=%s | W20(1000x)=%s | tamper(ct/mac/nc/aad)=%s\n",
               (ok1 && eq) ? "PASS" : "FAIL", w20_ok ? "PASS" : "FAIL",
               (rej_ct && rej_mac && rej_nc && rej_aad) ? "ALL REJECTED (PASS)" : "FAIL");
        return all_pass ? 0 : 1;
    }
    if (argc == 6 && strcmp(argv[1], "try-key") == 0) {
        unsigned char k[32], nc[16], ct[4096], mac[32], pt[4094];
        size_t pl = 0;
        if (hex_dec(argv[2], k, 32) != 32 || hex_dec(argv[4], nc, 16) != 16 || hex_dec(argv[5], mac, 32) != 32) {
            fprintf(stderr, "[ERROR] Parametros hex invalidos.\n");
            return 1;
        }
        FILE *f = fopen(argv[3], "rb");
        if (!f) { fprintf(stderr, "[ERROR] No se puede leer %s\n", argv[3]); return 1; }
        size_t got = fread(ct, 1, 4096, f);
        fclose(f);
        if (got != 4096U) { return 1; }
        const char *aad = "ART_SPA_TIER3_BLOK_AEAD_W20_CHALLENGE_2026";
        if (blok_dec(ct, mac, k, (const unsigned char *)aad, strlen(aad), nc, pt, &pl)) {
            printf("[BREAK VERIFIED] Plaintext (%zu B): %.*s\n", pl, (int)pl, pt);
            return 0;
        }
        printf("[REJECTED] MAC mismatch under candidate key.\n");
        return 2;
    }
    fprintf(stderr, "Uso:\n  %s self-test\n  %s try-key <key_hex64> <ct_bin_4096> <nonce_hex32> <mac_hex64>\n", argv[0], argv[0]);
    return 1;
}
