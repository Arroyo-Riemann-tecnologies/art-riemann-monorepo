/* ARROYO RIEMANN TECHNOLOGIES SpA — DRAFT-ARROYO-GAP32-SPONGE1024-02 VERIFIER (MIT) */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#define BLOK_OK                0
#define BLOK_ERR_AUTH         -1
#define BLOK_ERR_MALFORMED    -2
#define BLOK_ERR_OID_MISMATCH -3
#define BLOK_ERR_KEY_LIMIT    -4

#define OID_SPONGE1024_24R  "1.3.6.1.4.1.67975.1.1.1"
#define OID_BLOK_AEAD_V1    "1.3.6.1.4.1.67975.1.4.1"

#define DOM_INIT UINT64_C(0x424C4F4B5F414541)
#define DOM_AD   UINT64_C(0x424C4F4B5F41445F)
#define DOM_MSG  UINT64_C(0x424C4F4B5F4D5347)
#define DOM_TAG  UINT64_C(0x424C4F4B5F544147)

#define BLOK_DEFAULT_MAX_MSGS   (UINT64_C(1) << 48)
#define BLOK_DEFAULT_MAX_BYTES  (UINT64_C(1) << 50)
#define BLOK_DEFAULT_MAX_FAILS  (UINT64_C(1) << 32)

static const uint64_t SPONGE_IV_16[16] = {
    UINT64_C(0x9e3779b97f4a7c15), UINT64_C(0xb7e151628aed2a6b),
    UINT64_C(0x243f6a8885a308d3), UINT64_C(0x6a09e667f3bcc908),
    UINT64_C(0xbb67ae8584caa73b), UINT64_C(0x3c6ef372fe94f82b),
    UINT64_C(0x93c467e37db0c7a4), UINT64_C(0xb17217f7d1cf79ac),
    UINT64_C(0xa54ff53a5f1d36f1), UINT64_C(0x510e527fade682d1),
    UINT64_C(0x9b05688c2b3e6c1f), UINT64_C(0x1f83d9abfb41bd6b),
    UINT64_C(0x5be0cd19137e2179), UINT64_C(0xcbbb9d5dc1059ed8),
    UINT64_C(0x629a292a367cd507), UINT64_C(0x9159015a3070dd17)
};
static const uint64_t GOLDEN_HEX   = UINT64_C(0x9e3779b97f4a7c15);
static const uint64_t PRIME_DISP_1 = UINT64_C(0xbf58476d1ce4e5b9);
static const uint64_t PRIME_DISP_2 = UINT64_C(0x94d049bb133111eb);

static void secure_wipe(void *ptr, size_t len) { volatile uint8_t *p = (volatile uint8_t *)ptr; while (len--) *p++ = 0; }
static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0; for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]); return diff == 0;
}
static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline uint64_t load_le64(const uint8_t p[8]) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}
static inline void store_le64(uint8_t p[8], uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}
static inline void mix4_biyectivo(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a += *b ^ rc;                 *d = rotl64(*d ^ *a, 32);
    *c += *d;                      *b = rotl64(*b ^ *c, 24);
    *a = (*a + *b) * PRIME_DISP_1; *a ^= (*a >> 31);
    *d = rotl64(*d ^ *a, 16);
    *c = (*c + *d) * PRIME_DISP_2; *c ^= (*c >> 29);
    *b = rotl64(*b ^ *c, 7);
}
static void sponge1024_permute_r(uint64_t s[16], uint64_t domain_rc, unsigned int rounds) {
    for (unsigned int r = 0; r < rounds; ++r) {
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

typedef struct {
    uint8_t key[32]; char mode_oid[40];
    uint64_t msgs_used, bytes_used, fails_used, max_msgs, max_bytes, max_fails;
    int retired;
} blok_aead_ctx_t;

static int blok_ctx_init(blok_aead_ctx_t *ctx, const char *mode_oid, const uint8_t *key, size_t key_len,
                         uint64_t max_msgs, uint64_t max_bytes, uint64_t max_fails) {
    if (!ctx || !mode_oid || !key || key_len != 32U) return BLOK_ERR_MALFORMED;
    if (strcmp(mode_oid, OID_BLOK_AEAD_V1) != 0) return BLOK_ERR_OID_MISMATCH;
    memset(ctx, 0, sizeof(*ctx)); memcpy(ctx->key, key, 32U);
    strncpy(ctx->mode_oid, mode_oid, sizeof(ctx->mode_oid) - 1U);
    ctx->max_msgs  = max_msgs  ? max_msgs  : BLOK_DEFAULT_MAX_MSGS;
    ctx->max_bytes = max_bytes ? max_bytes : BLOK_DEFAULT_MAX_BYTES;
    ctx->max_fails = max_fails ? max_fails : BLOK_DEFAULT_MAX_FAILS;
    return BLOK_OK;
}
static void blok_ctx_retire(blok_aead_ctx_t *ctx) { if (ctx) { secure_wipe(ctx->key, sizeof(ctx->key)); ctx->retired = 1; } }
static void rate_xor_block(uint64_t s[16], const uint8_t blk[64]) { for (int i = 0; i < 8; ++i) s[i] ^= load_le64(blk + (size_t)i * 8U); }
static void rate_to_bytes(const uint64_t s[16], uint8_t out[64])  { for (int i = 0; i < 8; ++i) store_le64(out + (size_t)i * 8U, s[i]); }
static void bytes_to_rate(uint64_t s[16], const uint8_t in[64])   { for (int i = 0; i < 8; ++i) s[i] = load_le64(in + (size_t)i * 8U); }

static void blok_init_and_ad(uint64_t s[16], const uint8_t key[32], const uint8_t nonce[24],
                             const uint8_t *ad, size_t ad_len, size_t msg_len) {
    memcpy(s, SPONGE_IV_16, 16U * sizeof(uint64_t));
    uint8_t blk[64];
    memcpy(blk, key, 32U); memcpy(blk + 32, nonce, 24U); store_le64(blk + 56, (uint64_t)ad_len);
    rate_xor_block(s, blk); sponge1024_permute_r(s, DOM_INIT ^ UINT64_C(0), 24U);
    memset(blk, 0, sizeof(blk)); store_le64(blk, (uint64_t)msg_len); blk[8] = 0x80U; blk[63] ^= 0x01U;
    rate_xor_block(s, blk); sponge1024_permute_r(s, DOM_INIT ^ UINT64_C(1), 24U);
    for (int j = 0; j < 4; ++j) s[8 + j] ^= load_le64(key + (size_t)j * 8U);
    if (ad_len > 0U) {
        size_t full = ad_len / 64U, rem = ad_len % 64U;
        for (size_t i = 0; i < full; ++i) { rate_xor_block(s, ad + i * 64U); sponge1024_permute_r(s, DOM_AD ^ (uint64_t)i, 24U); }
        memset(blk, 0, sizeof(blk)); if (rem > 0U) memcpy(blk, ad + full * 64U, rem);
        blk[rem] ^= 0x80U; blk[63] ^= 0x01U;
        rate_xor_block(s, blk); sponge1024_permute_r(s, DOM_AD ^ (uint64_t)full, 24U);
    }
    s[15] ^= UINT64_C(1); secure_wipe(blk, sizeof(blk));
}
static void blok_finalize_tag(uint64_t s[16], const uint8_t key[32], uint8_t tag[32]) {
    for (int j = 0; j < 4; ++j) s[8 + j] ^= load_le64(key + (size_t)j * 8U);
    sponge1024_permute_r(s, DOM_TAG, 24U);
    for (int j = 0; j < 4; ++j) store_le64(tag + (size_t)j * 8U, s[j] ^ rotl64(s[8 + j], 29U));
}
static int blok_aead_encrypt(blok_aead_ctx_t *ctx, const char *expected_oid, const uint8_t *nonce, size_t nonce_len,
                             const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t pt_len,
                             uint8_t *ct, uint8_t *tag, size_t tag_len) {
    if (!ctx || !expected_oid || !nonce || !tag || nonce_len != 24U || tag_len != 32U) return BLOK_ERR_MALFORMED;
    if ((ad_len > 0U && !ad) || (pt_len > 0U && (!pt || !ct))) return BLOK_ERR_MALFORMED;
    if (strcmp(expected_oid, OID_BLOK_AEAD_V1) != 0 || strcmp(ctx->mode_oid, OID_BLOK_AEAD_V1) != 0) return BLOK_ERR_OID_MISMATCH;
    if (ctx->retired || ctx->msgs_used >= ctx->max_msgs || ctx->fails_used >= ctx->max_fails ||
        (uint64_t)pt_len > (ctx->max_bytes - ctx->bytes_used)) { blok_ctx_retire(ctx); return BLOK_ERR_KEY_LIMIT; }
    uint64_t s[16]; uint8_t rate[64];
    blok_init_and_ad(s, ctx->key, nonce, ad, ad_len, pt_len);
    if (pt_len > 0U) {
        size_t full = pt_len / 64U, rem = pt_len % 64U;
        for (size_t i = 0; i < full; ++i) {
            rate_to_bytes(s, rate);
            for (size_t b = 0; b < 64U; ++b) { uint8_t c = (uint8_t)(pt[i * 64U + b] ^ rate[b]); ct[i * 64U + b] = c; rate[b] = c; }
            bytes_to_rate(s, rate); sponge1024_permute_r(s, DOM_MSG ^ (uint64_t)i, 24U);
        }
        rate_to_bytes(s, rate);
        for (size_t b = 0; b < rem; ++b) { uint8_t c = (uint8_t)(pt[full * 64U + b] ^ rate[b]); ct[full * 64U + b] = c; rate[b] = c; }
        rate[rem] ^= 0x80U; rate[63] ^= 0x01U;
        bytes_to_rate(s, rate); sponge1024_permute_r(s, DOM_MSG ^ (uint64_t)full, 24U);
    }
    blok_finalize_tag(s, ctx->key, tag);
    ctx->msgs_used += 1U; ctx->bytes_used += (uint64_t)pt_len;
    secure_wipe(s, sizeof(s)); secure_wipe(rate, sizeof(rate));
    return BLOK_OK;
}
static int blok_aead_decrypt(blok_aead_ctx_t *ctx, const char *expected_oid, const uint8_t *nonce, size_t nonce_len,
                             const uint8_t *ad, size_t ad_len, const uint8_t *ct, size_t ct_len,
                             const uint8_t *tag, size_t tag_len, uint8_t *pt_out) {
    if (!ctx || !expected_oid || !nonce || !tag || nonce_len != 24U || tag_len != 32U) return BLOK_ERR_MALFORMED;
    if ((ad_len > 0U && !ad) || (ct_len > 0U && (!ct || !pt_out))) return BLOK_ERR_MALFORMED;
    if (strcmp(expected_oid, OID_BLOK_AEAD_V1) != 0 || strcmp(ctx->mode_oid, OID_BLOK_AEAD_V1) != 0) {
        if (ct_len > 0U && pt_out) { secure_wipe(pt_out, ct_len); }
        return BLOK_ERR_OID_MISMATCH;
    }
    if (ctx->retired || ctx->fails_used >= ctx->max_fails || (uint64_t)ct_len > (ctx->max_bytes - ctx->bytes_used)) {
        if (ct_len > 0U && pt_out) { secure_wipe(pt_out, ct_len); }
        blok_ctx_retire(ctx);
        return BLOK_ERR_KEY_LIMIT;
    }
    uint64_t s[16]; uint8_t rate[64], tag_calc[32];
    blok_init_and_ad(s, ctx->key, nonce, ad, ad_len, ct_len);
    if (ct_len > 0U) {
        size_t full = ct_len / 64U, rem = ct_len % 64U;
        for (size_t i = 0; i < full; ++i) {
            rate_to_bytes(s, rate);
            for (size_t b = 0; b < 64U; ++b) { uint8_t c = ct[i * 64U + b]; pt_out[i * 64U + b] = (uint8_t)(c ^ rate[b]); rate[b] = c; }
            bytes_to_rate(s, rate); sponge1024_permute_r(s, DOM_MSG ^ (uint64_t)i, 24U);
        }
        rate_to_bytes(s, rate);
        for (size_t b = 0; b < rem; ++b) { uint8_t c = ct[full * 64U + b]; pt_out[full * 64U + b] = (uint8_t)(c ^ rate[b]); rate[b] = c; }
        rate[rem] ^= 0x80U; rate[63] ^= 0x01U;
        bytes_to_rate(s, rate); sponge1024_permute_r(s, DOM_MSG ^ (uint64_t)full, 24U);
    }
    blok_finalize_tag(s, ctx->key, tag_calc);
    int ok = ct_memeq(tag, tag_calc, 32U);
    secure_wipe(s, sizeof(s)); secure_wipe(rate, sizeof(rate)); secure_wipe(tag_calc, sizeof(tag_calc));
    if (!ok) {
        if (ct_len > 0U && pt_out) secure_wipe(pt_out, ct_len);
        ctx->fails_used += 1U; if (ctx->fails_used >= ctx->max_fails) blok_ctx_retire(ctx);
        return BLOK_ERR_AUTH;
    }
    ctx->bytes_used += (uint64_t)ct_len;
    return BLOK_OK;
}
int main(void) {
    struct { unsigned int R; uint64_t s0, s1, s14, s15; } pk[5] = {
        { 1U,UINT64_C(0xe7c704bd6a18942a),UINT64_C(0xc837e733db8456f4),UINT64_C(0x6190c7de6316980d),UINT64_C(0x2bd237f0922bf961) },
        { 2U,UINT64_C(0x8612e40d603e6b4f),UINT64_C(0x470cfefeb78901e5),UINT64_C(0x07b2221bb0d93ed1),UINT64_C(0xb79545570fe74231) },
        { 4U,UINT64_C(0xfe981a13217a9ac5),UINT64_C(0x1f1c2cccc07ec854),UINT64_C(0x67940011de91dbd2),UINT64_C(0xf1ddd557e4db4430) },
        {12U,UINT64_C(0xe5b9eaa21696a9c2),UINT64_C(0xd21f01ce120551f7),UINT64_C(0x71b6e112ac433d2f),UINT64_C(0x89dadd5ab125b5a1) },
        {24U,UINT64_C(0x4229aaffef088802),UINT64_C(0xe1a02e6b7b6a1018),UINT64_C(0x173f9491243a51a7),UINT64_C(0x1d75b46405f4963e) },
    };
    for (int i = 0; i < 5; ++i) {
        uint64_t s[16]; memset(s, 0, sizeof(s)); sponge1024_permute_r(s, 0ULL, pk[i].R);
        if (s[0]!=pk[i].s0 || s[1]!=pk[i].s1 || s[14]!=pk[i].s14 || s[15]!=pk[i].s15) return 1;
    }
    uint8_t K[32], N[24], ad[128], pt[128], ct[128], dec[128], tag[32], z31[31];
    for (size_t i = 0; i < 32U; ++i) K[i] = (uint8_t)i;
    for (size_t i = 0; i < 24U; ++i) N[i] = (uint8_t)(0x20U + i);
    for (size_t i = 0; i < 128U; ++i) { ad[i] = (uint8_t)(0xA0U + (i & 0x3FU)); pt[i] = (uint8_t)(0x40U + (i & 0x3FU)); }
    memset(z31, 0, sizeof(z31));
    blok_aead_ctx_t ctx; if (blok_ctx_init(&ctx, OID_BLOK_AEAD_V1, K, 32U, 0, 0, 0) != BLOK_OK) return 2;
    size_t lens[5][2] = {{0,0},{17,31},{63,63},{64,64},{128,128}};
    for (int i = 0; i < 5; ++i) {
        N[23] = (uint8_t)(0x37U + (unsigned)i);
        if (blok_aead_encrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, lens[i][0]?ad:NULL, lens[i][0], lens[i][1]?pt:NULL, lens[i][1], lens[i][1]?ct:NULL, tag, 32U) != BLOK_OK) return 3;
        if (blok_aead_decrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, lens[i][0]?ad:NULL, lens[i][0], lens[i][1]?ct:NULL, lens[i][1], tag, 32U, lens[i][1]?dec:NULL) != BLOK_OK) return 4;
        if (lens[i][1] && memcmp(pt, dec, lens[i][1]) != 0) return 5;
    }
    N[23] = 0x38U;
    blok_aead_encrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, ad, 17U, pt, 31U, ct, tag, 32U);
    uint8_t tad[17], tct[31], ttag[32]; memcpy(tad,ad,17); memcpy(tct,ct,31); memcpy(ttag,tag,32);
    tad[0]^=1; memset(dec,0xCC,31); if (blok_aead_decrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, tad, 17U, ct, 31U, tag, 32U, dec)!=BLOK_ERR_AUTH || memcmp(dec,z31,31)!=0) return 10;
    tct[30]^=0x80; memset(dec,0xCC,31); if (blok_aead_decrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, ad, 17U, tct, 31U, tag, 32U, dec)!=BLOK_ERR_AUTH || memcmp(dec,z31,31)!=0) return 11;
    ttag[31]^=1; memset(dec,0xCC,31); if (blok_aead_decrypt(&ctx, OID_BLOK_AEAD_V1, N, 24U, ad, 17U, ct, 31U, ttag, 32U, dec)!=BLOK_ERR_AUTH || memcmp(dec,z31,31)!=0) return 12;
    if (blok_aead_decrypt(&ctx, OID_BLOK_AEAD_V1, N, 16U, ad, 17U, ct, 31U, tag, 32U, dec) != BLOK_ERR_MALFORMED) return 13;
    memset(dec,0xCC,31); if (blok_aead_decrypt(&ctx, OID_SPONGE1024_24R, N, 24U, ad, 17U, ct, 31U, tag, 32U, dec)!=BLOK_ERR_OID_MISMATCH || memcmp(dec,z31,31)!=0) return 14;
    blok_aead_ctx_t lctx; blok_ctx_init(&lctx, OID_BLOK_AEAD_V1, K, 32U, 1U, 1024U, 2U);
    if (blok_aead_encrypt(&lctx, OID_BLOK_AEAD_V1, N, 24U, ad, 17U, pt, 31U, ct, tag, 32U) != BLOK_OK) return 15;
    N[23] = 0x99U;
    if (blok_aead_encrypt(&lctx, OID_BLOK_AEAD_V1, N, 24U, ad, 17U, pt, 31U, ct, tag, 32U) != BLOK_ERR_KEY_LIMIT || !lctx.retired) return 16;
    blok_ctx_retire(&ctx);
    printf("[PASS ALL] draft-arroyo-gap32-sponge1024-02 C11 Verifier: 5 Perm KATs + 5 Pos Boundary KATs + 6 Neg Fail-Closed KATs\n");
    return 0;
}
