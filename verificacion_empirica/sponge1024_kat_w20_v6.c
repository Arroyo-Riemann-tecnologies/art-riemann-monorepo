#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Paridad BIT-A-BIT con motor_core.c V5.1 (Arroyo Riemann Technologies SpA)
static const uint64_t SPONGE_IV_16[16] = {
    0x9e3779b97f4a7c15ULL, 0xb7e151628aed2a6bULL, 0x243f6a8885a308d3ULL, 0x6a09e667f3bcc908ULL,
    0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0x93c467e37db0c7a4ULL, 0xb17217f7d1cf79acULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
    0x5be0cd19137e2179ULL, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL
};
static const uint64_t GOLDEN_HEX   = 0x9e3779b97f4a7c15ULL;
static const uint64_t PRIME_DISP_1 = 0xbf58476d1ce4e5b9ULL;
static const uint64_t PRIME_DISP_2 = 0x94d049bb133111ebULL;

static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }

static inline void mix4_biyectivo(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a += *b ^ rc;                 *d = rotl64(*d ^ *a, 32);
    *c += *d;                      *b = rotl64(*b ^ *c, 24);
    *a = (*a + *b) * PRIME_DISP_1; *a ^= (*a >> 31);
    *d = rotl64(*d ^ *a, 16);
    *c = (*c + *d) * PRIME_DISP_2; *c ^= (*c >> 29);
    *b = rotl64(*b ^ *c, 7);
}

static void sponge1024_permute_r(uint64_t s[16], uint64_t domain_rc, unsigned int rounds) {
    for (unsigned int r = 0; r < rounds; r++) {
        uint64_t rc0 = domain_rc ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 1U));
        uint64_t rc1 = domain_rc ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 2U));
        uint64_t rc2 = domain_rc ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 3U));
        uint64_t rc3 = domain_rc ^ (GOLDEN_HEX * (uint64_t)(r * 4U + 4U));
        mix4_biyectivo(&s[0], &s[4], &s[8],  &s[12], rc0);
        mix4_biyectivo(&s[1], &s[5], &s[9],  &s[13], rc1);
        mix4_biyectivo(&s[2], &s[6], &s[10], &s[14], rc2);
        mix4_biyectivo(&s[3], &s[7], &s[11], &s[15], rc3);
        mix4_biyectivo(&s[0], &s[5], &s[10], &s[15], rotl64(rc0, 19));
        mix4_biyectivo(&s[1], &s[6], &s[11], &s[12], rotl64(rc1, 29));
        mix4_biyectivo(&s[2], &s[7], &s[8],  &s[13], rotl64(rc2, 37));
        mix4_biyectivo(&s[3], &s[4], &s[9],  &s[14], rotl64(rc3, 47));
        uint64_t r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
        s[0]=s[4];  s[1]=s[5];  s[2]=s[6];  s[3]=s[7];
        s[4]=s[8];  s[5]=s[9];  s[6]=s[10]; s[7]=s[11];
        s[8]=s[12]; s[9]=s[13]; s[10]=s[14]; s[11]=s[15];
        s[12]=r0;   s[13]=r1;   s[14]=r2;   s[15]=r3;
    }
}

// Capa de difusion lineal entera unimodular W20 en SL_16(Z/2^64Z): L_16 * U_16 = I_16 (O(1) puro, cero tablas)
static const int8_t MU_16[17] = {0, 1, -1, -1, 0, -1, 1, -1, 0, 0, 1, -1, 0, -1, 1, 1, 0};

static void w20_apply_L16(const uint64_t in[16], uint64_t out[16]) {
    for (int m = 1; m <= 16; m++) {
        uint64_t acc = 0;
        for (int k = 1; k <= m; k++) acc += (uint64_t)(m / k) * in[k - 1];
        out[m - 1] = acc;
    }
}

static void w20_apply_U16(const uint64_t in[16], uint64_t out[16]) {
    for (int k = 1; k <= 16; k++) {
        uint64_t acc = 0;
        for (int r = 1; r <= k; r++) {
            int64_t coeff = 0;
            if (k % r == 0) coeff += MU_16[k / r];
            if (k % (r + 1) == 0) coeff -= MU_16[k / (r + 1)];
            acc += (uint64_t)coeff * in[r - 1];
        }
        out[k - 1] = acc;
    }
}

static int hamming_512(const uint64_t a[8], const uint64_t b[8]) {
    int d = 0;
    for (int i = 0; i < 8; i++) d += __builtin_popcountll(a[i] ^ b[i]);
    return d;
}

int main(void) {
    printf("=== ART SpA v6.0 LAB: KAT SPONGE-1024 (4/8/12/24R) + CAPA UNIMODULAR W20 ===\n\n");
    unsigned int rlist[4] = {4, 8, 12, 24};
    for (int ri = 0; ri < 4; ri++) {
        unsigned int R = rlist[ri];
        uint64_t s1[16], s2[16];
        memcpy(s1, SPONGE_IV_16, sizeof(s1));
        s1[12] ^= 0x47415033325F5635ULL;
        s1[15] ^= rotl64(0x47415033325F5635ULL, 31) ^ GOLDEN_HEX;
        memcpy(s2, s1, sizeof(s2));
        s2[0] ^= 1ULL; // 1-bit flip en entrada

        sponge1024_permute_r(s1, 0x47415033325F5635ULL, R);
        sponge1024_permute_r(s2, 0x47415033325F5635ULL, R);
        uint64_t o1[8], o2[8];
        for (int i = 0; i < 8; i++) {
            o1[i] = s1[i] ^ rotl64(s1[i + 8], 29);
            o2[i] = s2[i] ^ rotl64(s2[i + 8], 29);
        }
        int hd = hamming_512(o1, o2);
        printf("[KAT R=%2u] out[0..3]=%016llx%016llx%016llx%016llx | SAC-512=%d/512 (%.2f%%)\n",
               R, (unsigned long long)o1[0], (unsigned long long)o1[1],
               (unsigned long long)o1[2], (unsigned long long)o1[3], hd, (hd * 100.0) / 512.0);
    }

    // Verificacion exacta biyectiva W20: U_16(L_16(x)) == x mod 2^64 (error = 0 bits)
    uint64_t x[16], y[16], z[16];
    for (int i = 0; i < 16; i++) x[i] = SPONGE_IV_16[i] ^ (GOLDEN_HEX * (uint64_t)(i + 1));
    w20_apply_L16(x, y);
    w20_apply_U16(y, z);
    int errs = 0;
    for (int i = 0; i < 16; i++) if (x[i] != z[i]) errs++;
    printf("\n[W20 SL_16(Z/2^64Z)] Biyeccion exacta U_16(L_16(x)) == x : errores = %d / 16\n", errs);
    return errs == 0 ? 0 : 1;
}
