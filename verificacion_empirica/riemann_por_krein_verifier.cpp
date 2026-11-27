#include <iostream>
#include <iomanip>
#include <vector>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cmath>

static constexpr uint64_t IV16[16] = {
    0x9e3779b97f4a7c15ULL, 0xb7e151628aed2a6bULL, 0x243f6a8885a308d3ULL, 0x6a09e667f3bcc908ULL,
    0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0x93c467e37db0c7a4ULL, 0xb17217f7d1cf79acULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
    0x5be0cd19137e2179ULL, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL
};
static inline uint64_t rotl64(uint64_t x, unsigned int k) { return (x << k) | (x >> (64U - k)); }
static inline void mix4(uint64_t &a, uint64_t &b, uint64_t &c, uint64_t &d, uint64_t rc) {
    a += b ^ rc; d = rotl64(d ^ a, 32); c += d; b = rotl64(b ^ c, 24);
    a = (a + b) * 0xbf58476d1ce4e5b9ULL; a ^= (a >> 31); d = rotl64(d ^ a, 16);
    c = (c + d) * 0x94d049bb133111ebULL; c ^= (c >> 29); b = rotl64(b ^ c, 7);
}
static void permute24(uint64_t s[16], uint64_t dom) {
    for (uint64_t r = 0; r < 24; ++r) {
        uint64_t rc0 = dom ^ (0x9e3779b97f4a7c15ULL * (r * 4 + 1));
        uint64_t rc1 = dom ^ (0x9e3779b97f4a7c15ULL * (r * 4 + 2));
        uint64_t rc2 = dom ^ (0x9e3779b97f4a7c15ULL * (r * 4 + 3));
        uint64_t rc3 = dom ^ (0x9e3779b97f4a7c15ULL * (r * 4 + 4));
        mix4(s[0],s[4],s[8],s[12],rc0); mix4(s[1],s[5],s[9],s[13],rc1);
        mix4(s[2],s[6],s[10],s[14],rc2); mix4(s[3],s[7],s[11],s[15],rc3);
        mix4(s[0],s[5],s[10],s[15],rotl64(rc0,19)); mix4(s[1],s[6],s[11],s[12],rotl64(rc1,29));
        mix4(s[2],s[7],s[8],s[13],rotl64(rc2,37)); mix4(s[3],s[4],s[9],s[14],rotl64(rc3,47));
        uint64_t r0=s[0],r1=s[1],r2=s[2],r3=s[3];
        s[0]=s[4];s[1]=s[5];s[2]=s[6];s[3]=s[7]; s[4]=s[8];s[5]=s[9];s[6]=s[10];s[7]=s[11];
        s[8]=s[12];s[9]=s[13];s[10]=s[14];s[11]=s[15]; s[12]=r0;s[13]=r1;s[14]=r2;s[15]=r3;
    }
}

int main() {
    std::cout << "=== ART SpA — BENCHMARK REAL O(1) SPONGE-1024 PoR + PROYECCION KREIN ===\n\n";
    constexpr int ITERS = 2000;
    std::vector<double> ns(ITERS);
    uint64_t s[16];
    volatile uint64_t sink = 0;
    for (int i = 0; i < ITERS; ++i) {
        for (int k = 0; k < 16; ++k) s[k] = IV16[k] ^ static_cast<uint64_t>(i);
        auto t0 = std::chrono::steady_clock::now();
        permute24(s, 0x504F525F56353900ULL);
        auto t1 = std::chrono::steady_clock::now();
        sink ^= s[0];
        ns[i] = std::chrono::duration<double, std::nano>(t1 - t0).count();
    }
    std::sort(ns.begin(), ns.end());
    double sum = 0; for (double v : ns) sum += v;
    double mean = sum / ITERS;
    std::cout << std::fixed << std::setprecision(1)
              << "[1] Latencia real Sponge-1024 24R (N=" << ITERS << "):\n"
              << "    Mediana = " << ns[ITERS/2] << " ns | Media = " << mean
              << " ns | p99 = " << ns[(ITERS*99)/100] << " ns (sink=" << std::hex << (sink & 0xFFFF) << std::dec << ")\n\n";

    // Proyeccion exacta de Krein K+ hacia varianza 0.5 sobre vector real
    std::vector<double> x = {1.618033988749895, -3.141592653589793, 2.718281828459045, 14.134725, -42.0, 0.007};
    double m = 0; for (double v : x) m += v; m /= x.size();
    double v_in = 0; for (double v : x) v_in += (v - m) * (v - m); v_in /= x.size();
    double scale = std::sqrt(0.5 / v_in);
    double m2 = 0;
    for (double &v : x) { v = (v - m) * scale + 0.5; m2 += v; }
    m2 /= x.size();
    double v_out = 0; for (double v : x) v_out += (v - m2) * (v - m2); v_out /= x.size();
    std::cout << std::setprecision(15)
              << "[2] Proyeccion Krein K+:\n"
              << "    Varianza entrada = " << v_in << " -> Varianza salida = " << v_out << "\n";
    return 0;
}
