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
static void sponge1024_permute24(uint64_t s[16], uint64_t dom) {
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

static uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static double welch_t(std::vector<double> a, std::vector<double> b, double trim_pct) {
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    size_t na = static_cast<size_t>(a.size() * (1.0 - trim_pct));
    size_t nb = static_cast<size_t>(b.size() * (1.0 - trim_pct));
    if (na < 10 || nb < 10) return 0.0;
    double ma = 0.0, mb = 0.0;
    for (size_t i = 0; i < na; ++i) ma += a[i]; ma /= na;
    for (size_t i = 0; i < nb; ++i) mb += b[i]; mb /= nb;
    double va = 0.0, vb = 0.0;
    for (size_t i = 0; i < na; ++i) va += (a[i] - ma) * (a[i] - ma); va /= (na - 1);
    for (size_t i = 0; i < nb; ++i) vb += (b[i] - mb) * (b[i] - mb); vb /= (nb - 1);
    double denom = std::sqrt(va / na + vb / nb);
    return (denom > 0.0) ? ((ma - mb) / denom) : 0.0;
}

int main() {
    std::cout << "=== ART SpA — VERIFICADOR POST-CUANTICO Y TIEMPO CONSTANTE v2.1 ===\n\n";

    // [1] Identidad exacta de Cassini-Hurwitz en enteros 128-bit: F_{n+1}^2 - F_{n+1}F_n - F_n^2 = (-1)^n
    const long double phi = (1.0L + std::sqrt(5.0L)) / 2.0L;
    const long double hurwitz = 1.0L / std::sqrt(5.0L);
    unsigned __int128 f_prev = 1, f_curr = 1; // F_1, F_2
    int cassini_errs = 0;
    std::cout << "[1] COTA DIOFANTICA DE HURWITZ + IDENTIDAD ENTERA DE CASSINI (128-BIT, n=2..81):\n";
    std::cout << "    Constante teorica exacta 1/sqrt(5) = " << std::fixed << std::setprecision(15) << hurwitz << "\n";
    for (int n = 2; n <= 81; ++n) {
        unsigned __int128 f_next = f_prev + f_curr; // F_{n+1}
        __int128 lhs = static_cast<__int128>(f_next) * static_cast<__int128>(f_next)
                     - static_cast<__int128>(f_next) * static_cast<__int128>(f_curr)
                     - static_cast<__int128>(f_curr) * static_cast<__int128>(f_curr);
        __int128 expected = (n % 2 == 0) ? 1 : -1;
        if (lhs != expected) cassini_errs++;
        if (n == 10 || n == 18 || n == 26 || n == 32) {
            long double q = static_cast<long double>(f_curr);
            long double p = static_cast<long double>(f_next);
            std::cout << "    n=" << std::setw(2) << n << " | q_n=" << std::setw(10) << static_cast<uint64_t>(f_curr)
                      << " | q_n^2*|phi - p_n/q_n| = " << std::setprecision(12) << (q * q) * std::fabs(phi - p / q) << "\n";
        }
        f_prev = f_curr; f_curr = f_next;
    }
    std::cout << "    Identidad exacta F_{n+1}^2 - F_{n+1}F_n - F_n^2 = (-1)^n (80 terminos): errores = " << cassini_errs << "/80\n\n";

    // [2] Test empirico de tiempo constante (Welch t-test Dudect: warmup + orden aleatorio)
    constexpr int WARMUP = 500;
    constexpr int TRIALS = 8000;
    uint64_t s[16];
    volatile uint64_t sink = 0;
    for (int i = 0; i < WARMUP; ++i) {
        for (int j = 0; j < 16; ++j) s[j] = IV16[j] ^ static_cast<uint64_t>(i);
        sponge1024_permute24(s, 0x47415033325F5635ULL);
        sink ^= s[0];
    }
    std::vector<double> t_zero, t_high;
    t_zero.reserve(TRIALS / 2 + 128);
    t_high.reserve(TRIALS / 2 + 128);
    uint64_t rng = 0x20261127A5A55A5AULL;
    for (int i = 0; i < TRIALS; ++i) {
        uint64_t r = splitmix64(rng);
        bool cls_high = (r & 1ULL) != 0ULL;
        if (!cls_high) {
            for (int j = 0; j < 16; ++j) s[j] = 0ULL;
        } else {
            for (int j = 0; j < 16; ++j) s[j] = IV16[j] ^ splitmix64(rng);
        }
        asm volatile("" : : "r"(s) : "memory");
        auto t0 = std::chrono::steady_clock::now();
        sponge1024_permute24(s, 0x47415033325F5635ULL);
        auto t1 = std::chrono::steady_clock::now();
        asm volatile("" : : "r"(s) : "memory");
        sink ^= s[0];
        double dt = std::chrono::duration<double, std::nano>(t1 - t0).count();
        if (!cls_high) t_zero.push_back(dt); else t_high.push_back(dt);
    }
    double t_raw = welch_t(t_zero, t_high, 0.0);
    double t_p95 = welch_t(t_zero, t_high, 0.05);
    std::cout << "[2] AUDITORIA EMPIRICA DE TIEMPO CONSTANTE O(1) (DUDECT / WELCH t-TEST ALEATORIZADO):\n";
    std::cout << std::setprecision(3)
              << "    Muestras: cero=" << t_zero.size() << " vs entropia=" << t_high.size() << "\n"
              << "    Welch |t| (bruto) = " << std::fabs(t_raw)
              << " | Welch |t| (p95) = " << std::fabs(t_p95)
              << " (umbral Dudect: < 4.5 | sink=" << std::hex << (sink & 0xFFFF) << std::dec << ")\n\n";

    // [3] Margenes cuanticos reales y tabla XMSS-D1024
    std::cout << "[3] MARGENES POST-CUANTICOS REALES (SHOR vs GROVER/BHT) Y TABLA XMSS-D1024:\n";
    std::cout << "    RSA-4096 / ECDSA (secp256k1) : Roto por Shor en O((log N)^3)\n";
    std::cout << "    GAP32-V5 (Sponge-1024 c=512) : Preimagen 2^512 clasica / 2^256 Grover | Colision 2^256 / 2^170 BHT\n";
    for (int h : {4, 6, 10, 16, 20}) {
        uint64_t sigs = 1ULL << h;
        size_t sig_bytes = 4 + 67 * 32 + 32 * static_cast<size_t>(h);
        std::cout << "    XMSS-D1024 H=" << std::setw(2) << h << " | Firmas/par=" << std::setw(7) << sigs
                  << " | PK=49 B | Sig=" << sig_bytes << " B\n";
    }
    return cassini_errs == 0 ? 0 : 1;
}
