#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>

static const uint64_t IV16[16] = {
    0x9e3779b97f4a7c15ULL, 0xb7e151628aed2a6bULL, 0x243f6a8885a308d3ULL, 0x6a09e667f3bcc908ULL,
    0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0x93c467e37db0c7a4ULL, 0xb17217f7d1cf79acULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
    0x5be0cd19137e2179ULL, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL
};
static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline void mix4(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a += *b ^ rc; *d = rotl64(*d ^ *a, 32);
    *c += *d;      *b = rotl64(*b ^ *c, 24);
    *a = (*a + *b) * 0xbf58476d1ce4e5b9ULL; *a ^= (*a >> 31); *d = rotl64(*d ^ *a, 16);
    *c = (*c + *d) * 0x94d049bb133111ebULL; *c ^= (*c >> 29); *b = rotl64(*b ^ *c, 7);
}
static void perm24(uint64_t s[16], uint64_t dom) {
    for (unsigned int r = 0; r < 24; r++) {
        uint64_t rc0 = dom ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(r * 4U + 1U));
        uint64_t rc1 = dom ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(r * 4U + 2U));
        uint64_t rc2 = dom ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(r * 4U + 3U));
        uint64_t rc3 = dom ^ (0x9e3779b97f4a7c15ULL * (uint64_t)(r * 4U + 4U));
        mix4(&s[0], &s[4], &s[8],  &s[12], rc0); mix4(&s[1], &s[5], &s[9],  &s[13], rc1);
        mix4(&s[2], &s[6], &s[10], &s[14], rc2); mix4(&s[3], &s[7], &s[11], &s[15], rc3);
        mix4(&s[0], &s[5], &s[10], &s[15], rotl64(rc0, 19)); mix4(&s[1], &s[6], &s[11], &s[12], rotl64(rc1, 29));
        mix4(&s[2], &s[7], &s[8],  &s[13], rotl64(rc2, 37)); mix4(&s[3], &s[4], &s[9],  &s[14], rotl64(rc3, 47));
        uint64_t r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
        s[0]=s[4]; s[1]=s[5]; s[2]=s[6]; s[3]=s[7]; s[4]=s[8]; s[5]=s[9]; s[6]=s[10]; s[7]=s[11];
        s[8]=s[12]; s[9]=s[13]; s[10]=s[14]; s[11]=s[15]; s[12]=r0; s[13]=r1; s[14]=r2; s[15]=r3;
    }
}
static int ct_eq32(const unsigned char a[32], const unsigned char b[32]) {
    volatile unsigned char d = 0;
    for (int i = 0; i < 32; i++) { d |= (unsigned char)(a[i] ^ b[i]); }
    return d == 0;
}
static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}
/* Symmetric two-sided percentile trimming (lo..hi) to avoid one-sided bias under OS jitter */
static double welch_t_sym(double *a, size_t na_tot, double *b, size_t nb_tot, double trim_each_side) {
    qsort(a, na_tot, sizeof(double), cmp_dbl);
    qsort(b, nb_tot, sizeof(double), cmp_dbl);
    size_t la = (size_t)((double)na_tot * trim_each_side), ha = na_tot - la;
    size_t lb = (size_t)((double)nb_tot * trim_each_side), hb = nb_tot - lb;
    if (ha <= la + 10 || hb <= lb + 10) { return 0.0; }
    size_t na = ha - la, nb = hb - lb;
    double ma = 0.0, mb = 0.0, va = 0.0, vb = 0.0;
    for (size_t i = la; i < ha; i++) { ma += a[i]; } ma /= (double)na;
    for (size_t i = lb; i < hb; i++) { mb += b[i]; } mb /= (double)nb;
    for (size_t i = la; i < ha; i++) { double d = a[i] - ma; va += d * d; } va /= (double)(na - 1U);
    for (size_t i = lb; i < hb; i++) { double d = b[i] - mb; vb += d * d; } vb /= (double)(nb - 1U);
    double den = sqrt(va / (double)na + vb / (double)nb);
    return (den > 0.0) ? ((ma - mb) / den) : 0.0;
}
static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}
int main(void) {
    const size_t TRIALS_PERM = 12000U;
    const size_t BATCH_PERM  = 16U;
    double *t0 = (double *)malloc(TRIALS_PERM * sizeof(double));
    double *t1 = (double *)malloc(TRIALS_PERM * sizeof(double));
    if (!t0 || !t1) { return 1; }

    size_t n0 = 0, n1 = 0;
    uint64_t rng = 0x20261203A5A55A5AULL;
    volatile uint64_t zero_barrier = 0ULL;
    volatile uint64_t sink = 0ULL;
    uint64_t init_s[16], s[16];

    /* Warmup CPU frequency & instruction cache */
    for (size_t w = 0; w < 1000U; w++) {
        for (int j = 0; j < 16; j++) { s[j] = IV16[j] ^ (uint64_t)w; }
        perm24(s, 0x47415033325F5635ULL);
        sink ^= s[0];
    }
    /* Test 1: Sponge-1024 perm24 (Fixed all-zero vs Uniform random, batched x16) */
    for (size_t i = 0; i < TRIALS_PERM; i++) {
        int cls = (int)(splitmix64(&rng) & 1ULL);
        if (cls == 0) {
            for (int j = 0; j < 16; j++) { init_s[j] = zero_barrier; }
        } else {
            for (int j = 0; j < 16; j++) { init_s[j] = IV16[j] ^ splitmix64(&rng); }
        }
        double a = now_ns();
        for (size_t b = 0; b < BATCH_PERM; b++) {
            memcpy(s, init_s, sizeof(s));
            perm24(s, 0x47415033325F5635ULL ^ (uint64_t)b);
            sink ^= s[0];
        }
        double e = now_ns();
        if (cls == 0) { t0[n0++] = e - a; } else { t1[n1++] = e - a; }
    }
    double p_raw  = fabs(welch_t_sym(t0, n0, t1, n1, 0.0));
    double p_crop = fabs(welch_t_sym(t0, n0, t1, n1, 0.05));
    printf("TIER 5A SPONGE-1024 PERM24 (N=%zu vs %zu, batch=%zu): |t|_raw = %.3f | |t|_sym90 = %.3f (threshold < 4.5, sink=%04x)\n",
           n0, n1, BATCH_PERM, p_raw, p_crop, (unsigned int)(sink & 0xFFFFU));

    /* Test 2: ct_eq32 constant-time tag compare (equal vs byte-0 mismatch, batched x1024) */
    const size_t TRIALS_EQ = 10000U;
    const size_t BATCH_EQ  = 1024U;
    n0 = 0; n1 = 0;
    unsigned char ba[32], bb[32];
    for (size_t i = 0; i < TRIALS_EQ; i++) {
        int cls = (int)(splitmix64(&rng) & 1ULL);
        for (int j = 0; j < 32; j++) { ba[j] = (unsigned char)(splitmix64(&rng) & 0xFFU); bb[j] = ba[j]; }
        bb[0] ^= (unsigned char)cls;
        double a = now_ns();
        for (size_t b = 0; b < BATCH_EQ; b++) {
            ba[0] ^= (unsigned char)(b & 0xFFU);
            bb[0] ^= (unsigned char)(b & 0xFFU);
            sink ^= (uint64_t)ct_eq32(ba, bb);
        }
        double e = now_ns();
        if (cls == 0) { t0[n0++] = e - a; } else { t1[n1++] = e - a; }
    }
    double q_raw  = fabs(welch_t_sym(t0, n0, t1, n1, 0.0));
    double q_crop = fabs(welch_t_sym(t0, n0, t1, n1, 0.05));
    printf("TIER 5B CT_EQ32 MAC COMPARE (N=%zu vs %zu, batch=%zu): |t|_raw = %.3f | |t|_sym90 = %.3f (threshold < 4.5, sink=%04x)\n",
           n0, n1, BATCH_EQ, q_raw, q_crop, (unsigned int)(sink & 0xFFFFU));

    free(t0); free(t1);
    return 0;
}
