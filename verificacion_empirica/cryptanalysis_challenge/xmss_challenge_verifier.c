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
static const uint64_t GOLDEN_HEX = 0x9e3779b97f4a7c15ULL, P1 = 0xbf58476d1ce4e5b9ULL, P2 = 0x94d049bb133111ebULL;
static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline uint64_t load_le64(const unsigned char *p) { uint64_t v=0; for(int i=0;i<8;i++) v|=((uint64_t)p[i])<<(i*8); return v; }
static inline void store_le64(unsigned char *p, uint64_t v) { for(int i=0;i<8;i++) p[i]=(unsigned char)((v>>(i*8))&0xFFU); }
static inline uint32_t load_be32(const unsigned char *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static inline int ct_eq32(const unsigned char a[32], const unsigned char b[32]) { volatile unsigned char d=0; for(int i=0;i<32;i++) d|=(unsigned char)(a[i]^b[i]); return d==0; }
static inline void mix4(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d, uint64_t rc) {
    *a+=*b^rc; *d=rotl64(*d^*a,32); *c+=*d; *b=rotl64(*b^*c,24);
    *a=(*a+*b)*P1; *a^=(*a>>31); *d=rotl64(*d^*a,16);
    *c=(*c+*d)*P2; *c^=(*c>>29); *b=rotl64(*b^*c,7);
}
static void perm24(uint64_t s[16], uint64_t dom) {
    for (unsigned int r=0; r<24; r++) {
        uint64_t rc0=dom^(GOLDEN_HEX*(r*4U+1U)), rc1=dom^(GOLDEN_HEX*(r*4U+2U)), rc2=dom^(GOLDEN_HEX*(r*4U+3U)), rc3=dom^(GOLDEN_HEX*(r*4U+4U));
        mix4(&s[0],&s[4],&s[8],&s[12],rc0); mix4(&s[1],&s[5],&s[9],&s[13],rc1); mix4(&s[2],&s[6],&s[10],&s[14],rc2); mix4(&s[3],&s[7],&s[11],&s[15],rc3);
        mix4(&s[0],&s[5],&s[10],&s[15],rotl64(rc0,19)); mix4(&s[1],&s[6],&s[11],&s[12],rotl64(rc1,29)); mix4(&s[2],&s[7],&s[8],&s[13],rotl64(rc2,37)); mix4(&s[3],&s[4],&s[9],&s[14],rotl64(rc3,47));
        uint64_t r0=s[0],r1=s[1],r2=s[2],r3=s[3]; s[0]=s[4];s[1]=s[5];s[2]=s[6];s[3]=s[7]; s[4]=s[8];s[5]=s[9];s[6]=s[10];s[7]=s[11]; s[8]=s[12];s[9]=s[13];s[10]=s[14];s[11]=s[15]; s[12]=r0;s[13]=r1;s[14]=r2;s[15]=r3;
    }
}
typedef struct { uint64_t s[16], tot, blk, dom; unsigned char buf[64]; size_t bl; } sp_t;
static void sp_init(sp_t *c, uint64_t d) { memcpy(c->s, SPONGE_IV_16, sizeof(c->s)); c->s[12]^=d; c->s[15]^=rotl64(d,31)^GOLDEN_HEX; memset(c->buf,0,64); c->bl=0; c->tot=0; c->blk=0; c->dom=d; }
static void sp_blk(sp_t *c, const unsigned char b[64]) { for(int i=0;i<8;i++) c->s[i]^=load_le64(b+i*8); perm24(c->s, c->dom^c->blk++); }
static void sp_abs(sp_t *c, const unsigned char *p, size_t l) {
    c->tot+=l;
    if(c->bl>0){ size_t t=(64-c->bl<l)?(64-c->bl):l; memcpy(c->buf+c->bl,p,t); c->bl+=t; p+=t; l-=t; if(c->bl==64){sp_blk(c,c->buf);c->bl=0;} }
    while(l>=64){ sp_blk(c,p); p+=64; l-=64; }
    if(l>0){ memcpy(c->buf,p,l); c->bl=l; }
}
static void sp_fr(sp_t *c, const unsigned char *p, size_t l) { unsigned char lb[8]; store_le64(lb,l); sp_abs(c,lb,8); if(p&&l) sp_abs(c,p,l); }
static void sp_sq32(sp_t *c, unsigned char out[32]) {
    memset(c->buf+c->bl,0,64-c->bl); c->buf[c->bl]=0x80; c->buf[63]^=0x01; c->s[13]^=c->tot*GOLDEN_HEX; sp_blk(c,c->buf);
    for(int i=0;i<4;i++) store_le64(out+i*8, c->s[i]^rotl64(c->s[i+8],29));
}
static void wh32(uint64_t dom, const unsigned char *p1, size_t l1, uint32_t lf, uint32_t ch, uint32_t st, const unsigned char *p2, size_t l2, unsigned char out[32]) {
    sp_t sp; sp_init(&sp, dom^((uint64_t)lf<<32)); if(p1&&l1) sp_abs(&sp,p1,l1);
    unsigned char m[8]; store_le64(m,((uint64_t)ch<<32)|st); sp_abs(&sp,m,8); if(p2&&l2) sp_abs(&sp,p2,l2); sp_sq32(&sp,out);
}
static void mpar(const unsigned char ps[16], uint32_t lv, uint32_t idx, const unsigned char L[32], const unsigned char R[32], unsigned char out[32]) {
    sp_t sp; sp_init(&sp, 0x4D524B4C5F4E4F44ULL); unsigned char m[8]; store_le64(m,((uint64_t)lv<<32)|idx);
    sp_abs(&sp,ps,16); sp_abs(&sp,m,8); sp_abs(&sp,L,32); sp_abs(&sp,R,32); sp_sq32(&sp,out);
}
static int xmss_verify(const unsigned char pk[49], const unsigned char *msg, size_t ml, const unsigned char *sig, size_t sl) {
    uint32_t h=pk[0]; if(h<1||h>12||sl!=4U+67U*32U+h*32U) return 0;
    uint32_t lf=load_be32(sig); if(lf>=(1U<<h)) return 0;
    const unsigned char *ps=pk+1, *root=pk+17, *sw=sig+4, *au=sig+4+67U*32U;
    sp_t sp; sp_init(&sp, 0x574F54535F4D5347ULL);
    unsigned char lfb[4]={(unsigned char)(lf&0xFF),(unsigned char)((lf>>8)&0xFF),(unsigned char)((lf>>16)&0xFF),(unsigned char)((lf>>24)&0xFF)};
    sp_abs(&sp,ps,16); sp_abs(&sp,lfb,4); sp_fr(&sp,msg,ml);
    unsigned char dig[32]; sp_sq32(&sp,dig);
    uint32_t d[67], cs=0;
    for(int i=0;i<32;i++){ d[i*2]=(dig[i]>>4)&0xFU; d[i*2+1]=dig[i]&0xFU; cs+=(15U-d[i*2])+(15U-d[i*2+1]); }
    d[64]=(cs>>8)&0xFU; d[65]=(cs>>4)&0xFU; d[66]=cs&0xFU;
    unsigned char tips[67*32], node[32];
    for(uint32_t c=0;c<67;c++){
        unsigned char cc[32], nx[32]; memcpy(cc, sw+c*32, 32);
        for(uint32_t st=d[c]; st<15; st++){ wh32(0x574F54535F434800ULL, ps, 16, lf, c, st, cc, 32, nx); memcpy(cc, nx, 32); }
        memcpy(tips+c*32, cc, 32);
    }
    sp_init(&sp, 0x574F54535F504B00ULL); sp_abs(&sp,ps,16); sp_abs(&sp,lfb,4); sp_abs(&sp,tips,sizeof(tips)); sp_sq32(&sp,node);
    uint32_t idx=lf;
    for(uint32_t lv=0;lv<h;lv++){
        unsigned char par[32];
        if((idx&1U)==0U) mpar(ps,lv+1,idx>>1,node,au+lv*32,par); else mpar(ps,lv+1,idx>>1,au+lv*32,node,par);
        memcpy(node,par,32); idx>>=1;
    }
    return ct_eq32(node, root);
}
static int hex_decode(const char *hex, unsigned char *out, size_t max_len) {
    size_t n = strlen(hex); if (n % 2 != 0 || n / 2 > max_len) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (unsigned char)v;
    }
    return (int)(n / 2);
}
int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Uso: %s <pk_hex_98chars> <mensaje> <sig_hex>\n", argv[0]);
        return 1;
    }
    unsigned char pk[49], sig[4096];
    int pkl = hex_decode(argv[1], pk, sizeof(pk));
    int sgl = hex_decode(argv[3], sig, sizeof(sig));
    if (pkl != 49 || sgl <= 0) { fprintf(stderr, "[ERROR] Hex invalido.\n"); return 1; }
    int ok = xmss_verify(pk, (const unsigned char *)argv[2], strlen(argv[2]), sig, (size_t)sgl);
    printf("XMSS-D1024 VERIFY (%s): %s\n", argv[2], ok ? "VALID (PASS)" : "INVALID (REJECTED)");
    return ok ? 0 : 2;
}
