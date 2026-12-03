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
static const uint64_t GOLDEN_HEX   = 0x9e3779b97f4a7c15ULL;
static const uint64_t PRIME_DISP_1 = 0xbf58476d1ce4e5b9ULL;
static const uint64_t PRIME_DISP_2 = 0x94d049bb133111ebULL;
static const uint64_t DOM_CHAL     = 0x47415033325F5635ULL;

static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline uint64_t load_le64(const unsigned char *p) {
    uint64_t v = 0; for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (i * 8); return v;
}
static inline void store_le64(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)((v >> (i * 8)) & 0xFFU);
}
static inline void mix4(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a += *b ^ rc;                 *d = rotl64(*d ^ *a, 32);
    *c += *d;                      *b = rotl64(*b ^ *c, 24);
    *a = (*a + *b) * PRIME_DISP_1; *a ^= (*a >> 31);
    *d = rotl64(*d ^ *a, 16);
    *c = (*c + *d) * PRIME_DISP_2; *c ^= (*c >> 29);
    *b = rotl64(*b ^ *c, 7);
}
static void sponge1024_perm_r(uint64_t s[16], uint64_t dom, unsigned int rounds) {
    for (unsigned int r = 0; r < rounds; r++) {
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
static void sponge1024_hash_r(const unsigned char *msg, size_t len, unsigned int rounds, unsigned char out32[32]) {
    uint64_t s[16];
    memcpy(s, SPONGE_IV_16, sizeof(s));
    s[12] ^= DOM_CHAL; s[15] ^= rotl64(DOM_CHAL, 31) ^ GOLDEN_HEX;
    uint64_t blk_idx = 0;
    size_t off = 0;
    while (off + 64 <= len) {
        for (int i = 0; i < 8; i++) s[i] ^= load_le64(msg + off + (size_t)i * 8U);
        sponge1024_perm_r(s, DOM_CHAL ^ blk_idx++, rounds);
        off += 64;
    }
    unsigned char tail[64];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0) memcpy(tail, msg + off, rem);
    tail[rem] = 0x80; tail[63] ^= 0x01;
    s[13] ^= (uint64_t)len * GOLDEN_HEX;
    for (int i = 0; i < 8; i++) s[i] ^= load_le64(tail + (size_t)i * 8U);
    sponge1024_perm_r(s, DOM_CHAL ^ blk_idx, rounds);
    for (int i = 0; i < 4; i++) store_le64(out32 + (size_t)i * 8U, s[i] ^ rotl64(s[i + 8], 29));
}
static void to_hex(const unsigned char *b, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[i * 2] = H[(b[i] >> 4) & 0xFU]; out[i * 2 + 1] = H[b[i] & 0xFU]; }
    out[n * 2] = '\0';
}
static int parse_rounds(const char *s, unsigned int *out_r) {
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 24) return 0;
    *out_r = (unsigned int)v;
    return 1;
}
int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "check-collision") == 0) {
        unsigned int R = 0;
        if (!parse_rounds(argv[2], &R)) { fprintf(stderr, "[ERROR] R debe estar en [1..24].\n"); return 1; }
        const char *m1 = argv[3], *m2 = argv[4];
        if (strcmp(m1, m2) == 0) { printf("[REJECT] Mensajes identicos.\n"); return 1; }
        unsigned char h1[32], h2[32]; char x1[65], x2[65];
        sponge1024_hash_r((const unsigned char *)m1, strlen(m1), R, h1);
        sponge1024_hash_r((const unsigned char *)m2, strlen(m2), R, h2);
        to_hex(h1, 32, x1); to_hex(h2, 32, x2);
        printf("R=%u | H(m1)=%s\nR=%u | H(m2)=%s\n", R, x1, R, x2);
        if (memcmp(h1, h2, 32) == 0) { printf("[BREAK VERIFIED — FULL 256-BIT COLLISION AT R=%u]\n", R); return 0; }
        if (memcmp(h1, h2, 16) == 0) { printf("[BREAK VERIFIED — 128-BIT TRUNCATED COLLISION AT R=%u]\n", R); return 0; }
        printf("[NO COLLISION]\n"); return 2;
    }
    if (argc == 4 && strcmp(argv[1], "hash") == 0) {
        unsigned int R = 0;
        if (!parse_rounds(argv[2], &R)) { fprintf(stderr, "[ERROR] R debe estar en [1..24].\n"); return 1; }
        unsigned char h[32]; char x[65];
        sponge1024_hash_r((const unsigned char *)argv[3], strlen(argv[3]), R, h);
        to_hex(h, 32, x); printf("%s\n", x); return 0;
    }
    const char *seed_msg = "ART_SPA_GAP32_SPONGE1024_OPEN_CHALLENGE_2026";
    const unsigned int rounds_list[6] = {1, 2, 4, 8, 12, 24};
    const char *expected[6] = {
        "f09b9e0ef71cde1de26268fd49513a45152370e64ee1e57299842e1dbb9555a2",
        "805f09ffd9635315a8634d2a8e7bc3f18c356cffca493865d975eb3c9ec16397",
        "67d0e8cf4d824e21d5dfc93f961f51cd991670ea13e13d7645e547cc13a43eaa",
        "d26b56379d8b849630a102329086f9fb45f14aa1978b89a19c0752db74ce8467",
        "4b00ced70379b5552cc6f4417aa3a547f3d205c576a176952a522e65b7abe11d",
        "ecd6f9e3215950982379ebe263e0ffab2dd310ffbff6727d02a4299e82dc56df"
    };
    int all_ok = 1;
    printf("=== ART SpA — SPONGE-1024 CHALLENGE OFFICIAL REFERENCE VECTORS (R=1,2,4,8,12,24) ===\n");
    printf("Input: \"%s\"\n\n", seed_msg);
    for (int i = 0; i < 6; i++) {
        unsigned char h[32]; char x[65];
        sponge1024_hash_r((const unsigned char *)seed_msg, strlen(seed_msg), rounds_list[i], h);
        to_hex(h, 32, x);
        int match = (strcmp(x, expected[i]) == 0);
        if (!match) all_ok = 0;
        printf("  [R = %2u] Digest-256 = %s [%s]\n", rounds_list[i], x, match ? "KAT OK" : "MISMATCH");
    }
    printf("\nComandos de verificacion:\n");
    printf("  ./sponge1024_challenge_verifier hash <R> <mensaje>\n");
    printf("  ./sponge1024_challenge_verifier check-collision <R> <msg1> <msg2>\n");
    return all_ok ? 0 : 1;
}
