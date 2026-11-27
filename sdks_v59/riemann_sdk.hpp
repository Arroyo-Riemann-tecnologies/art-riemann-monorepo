#pragma once
#include <vector>
#include <string>
#include <string_view>
#include <cstring>
#include <cstdint>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <stdexcept>
#include <atomic>
#include <fstream>
#include <mutex>
#include <boost/multiprecision/cpp_int.hpp>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <net/if.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B C++20 HEADER-ONLY (V5.9.1)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye:    13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Seguridad:  Ratchet AEAD (R58A), mmap/mlock, O_NOFOLLOW, wipe físico, Multi-Pin TLS 1.3
// ==============================================================================

#define ART_SECURE_ZERO(ptr, size) do { \
    volatile unsigned char *vptr = (volatile unsigned char *)(ptr); \
    for (size_t _i = 0; _i < (size); ++_i) vptr[_i] = 0; \
    __asm__ __volatile__("" : : "r"(vptr) : "memory"); \
} while(0)

using namespace boost::multiprecision;
using gap32_int = number<cpp_int_backend<4096, 4096, unsigned_magnitude, unchecked, void>>;

namespace art_v59 {
    inline constexpr uint64_t GOLDEN_HEX   = 0x9e3779b97f4a7c15ULL;
    inline constexpr uint64_t PRIME_DISP_1 = 0xbf58476d1ce4e5b9ULL;
    inline constexpr uint64_t PRIME_DISP_2 = 0x94d049bb133111ebULL;
    inline constexpr size_t MAX_RESPONSE_BYTES = 16ULL * 1024ULL * 1024ULL;

    inline constexpr uint64_t SPONGE_IV_16[16] = {
        0x9e3779b97f4a7c15ULL, 0xb7e151628aed2a6bULL, 0x243f6a8885a308d3ULL, 0x6a09e667f3bcc908ULL,
        0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0x93c467e37db0c7a4ULL, 0xb17217f7d1cf79acULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL,
        0x5be0cd19137e2179ULL, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL
    };

    inline uint64_t rotl64(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }

    inline uint64_t load_le64(const unsigned char* p) noexcept {
        return static_cast<uint64_t>(p[0])
            | (static_cast<uint64_t>(p[1]) << 8)
            | (static_cast<uint64_t>(p[2]) << 16)
            | (static_cast<uint64_t>(p[3]) << 24)
            | (static_cast<uint64_t>(p[4]) << 32)
            | (static_cast<uint64_t>(p[5]) << 40)
            | (static_cast<uint64_t>(p[6]) << 48)
            | (static_cast<uint64_t>(p[7]) << 56);
    }

    inline void store_le64(unsigned char* p, uint64_t v) noexcept {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>((v >> (i * 8)) & 0xFFU);
    }

    inline bool ct_eq_bytes(const unsigned char* a, size_t la, const unsigned char* b, size_t lb) noexcept {
        if (la != lb) return false;
        unsigned char diff = 0;
        for (size_t i = 0; i < la; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
        __asm__ __volatile__("" : "+r"(diff) : : "memory");
        return diff == 0;
    }

    inline void hex_encode_ct(const unsigned char* data, size_t len, char* out_hex) noexcept {
        for (size_t i = 0; i < len; ++i) {
            int hi = (data[i] >> 4) & 0x0F;
            int lo = data[i] & 0x0F;
            out_hex[i * 2]     = static_cast<char>((48 + hi) + (((9 - hi) >> 31) & 1) * 39);
            out_hex[i * 2 + 1] = static_cast<char>((48 + lo) + (((9 - lo) >> 31) & 1) * 39);
        }
        out_hex[len * 2] = '\0';
    }

    inline unsigned char hex_nibble_ct(unsigned char c, unsigned char& ok) noexcept {
        int ci = static_cast<int>(c);
        int is_d = ((((ci - '0') >> 31) & 1) ^ 1) & (((('9' - ci) >> 31) & 1) ^ 1);
        int is_l = ((((ci - 'a') >> 31) & 1) ^ 1) & (((('f' - ci) >> 31) & 1) ^ 1);
        int is_u = ((((ci - 'A') >> 31) & 1) ^ 1) & (((('F' - ci) >> 31) & 1) ^ 1);
        ok = static_cast<unsigned char>(is_d | is_l | is_u);
        return static_cast<unsigned char>(is_d * (ci - '0') + is_l * (ci - 'a' + 10) + is_u * (ci - 'A' + 10));
    }

    inline bool hex_decode_ct(const char* hex, size_t len, std::vector<unsigned char>& out) {
        out.clear();
        if (len % 2 != 0) return false;
        out.resize(len / 2);
        unsigned char all_ok = 1;
        for (size_t i = 0; i < len; i += 2) {
            unsigned char ok1 = 0, ok2 = 0;
            unsigned char hi = hex_nibble_ct(static_cast<unsigned char>(hex[i]), ok1);
            unsigned char lo = hex_nibble_ct(static_cast<unsigned char>(hex[i + 1]), ok2);
            all_ok &= static_cast<unsigned char>(ok1 & ok2);
            out[i / 2] = static_cast<unsigned char>((hi << 4) | lo);
        }
        if (!all_ok) {
            if (!out.empty()) ART_SECURE_ZERO(out.data(), out.size());
            out.clear();
            return false;
        }
        return true;
    }

    inline bool es_hex_estricto(const std::string& s, size_t min_len, size_t max_len) noexcept {
        if (s.size() < min_len || s.size() > max_len) return false;
        unsigned char all_ok = 1;
        for (unsigned char c : s) {
            unsigned char ok = 0;
            (void)hex_nibble_ct(c, ok);
            all_ok &= ok;
        }
        return all_ok == 1;
    }

    inline void mix4_biyectivo(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d, uint64_t rc) noexcept {
        a += (b ^ rc);
        d = rotl64(d ^ a, 32);
        c += d;
        b = rotl64(b ^ c, 24);
        a = (a + b) * PRIME_DISP_1;
        a ^= (a >> 31);
        d = rotl64(d ^ a, 16);
        c = (c + d) * PRIME_DISP_2;
        c ^= (c >> 29);
        b = rotl64(b ^ c, 7);
    }

    inline void sponge1024_permute(uint64_t s[16], uint64_t domain_rc) noexcept {
        for (uint64_t r = 0; r < 24; ++r) {
            uint64_t rc0 = domain_rc ^ (GOLDEN_HEX * (r * 4 + 1));
            uint64_t rc1 = domain_rc ^ (GOLDEN_HEX * (r * 4 + 2));
            uint64_t rc2 = domain_rc ^ (GOLDEN_HEX * (r * 4 + 3));
            uint64_t rc3 = domain_rc ^ (GOLDEN_HEX * (r * 4 + 4));

            mix4_biyectivo(s[0], s[4], s[8],  s[12], rc0);
            mix4_biyectivo(s[1], s[5], s[9],  s[13], rc1);
            mix4_biyectivo(s[2], s[6], s[10], s[14], rc2);
            mix4_biyectivo(s[3], s[7], s[11], s[15], rc3);

            mix4_biyectivo(s[0], s[5], s[10], s[15], rotl64(rc0, 19));
            mix4_biyectivo(s[1], s[6], s[11], s[12], rotl64(rc1, 29));
            mix4_biyectivo(s[2], s[7], s[8],  s[13], rotl64(rc2, 37));
            mix4_biyectivo(s[3], s[4], s[9],  s[14], rotl64(rc3, 47));

            uint64_t r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
            s[0] = s[4];  s[1] = s[5];  s[2] = s[6];  s[3] = s[7];
            s[4] = s[8];  s[5] = s[9];  s[6] = s[10]; s[7] = s[11];
            s[8] = s[12]; s[9] = s[13]; s[10] = s[14]; s[11] = s[15];
            s[12] = r0;   s[13] = r1;   s[14] = r2;   s[15] = r3;
        }
    }

    struct Campo { const unsigned char* ptr; size_t len; };

    inline std::vector<unsigned char> sponge1024_digest(
        uint64_t domain_sep,
        const std::vector<Campo>& campos,
        size_t out_bytes = 32,
        uint64_t min_blocks_ct = 1
    ) {
        uint64_t s[16];
        std::memcpy(s, SPONGE_IV_16, sizeof(s));
        s[12] ^= domain_sep;
        s[15] ^= rotl64(domain_sep, 31) ^ GOLDEN_HEX;

        size_t total_bytes = 0;
        for (const auto& c : campos) total_bytes += 8 + c.len;
        std::vector<unsigned char> stream(total_bytes, 0);

        size_t pos = 0;
        for (const auto& c : campos) {
            store_le64(stream.data() + pos, static_cast<uint64_t>(c.len));
            pos += 8;
            if (c.len > 0 && c.ptr) {
                std::memcpy(stream.data() + pos, c.ptr, c.len);
                pos += c.len;
            }
        }

        uint64_t blocks_absorbed = 0;
        size_t off = 0;
        while (off + 64 <= total_bytes) {
            for (int i = 0; i < 8; ++i) s[i] ^= load_le64(stream.data() + off + i * 8);
            sponge1024_permute(s, domain_sep ^ blocks_absorbed);
            blocks_absorbed++;
            off += 64;
        }

        unsigned char tail[64];
        std::memset(tail, 0, sizeof(tail));
        size_t rem = total_bytes - off;
        if (rem > 0) std::memcpy(tail, stream.data() + off, rem);
        tail[rem] = 0x80;
        tail[63] ^= 0x01;
        s[13] ^= static_cast<uint64_t>(total_bytes) * GOLDEN_HEX;
        for (int i = 0; i < 8; ++i) s[i] ^= load_le64(tail + i * 8);
        sponge1024_permute(s, domain_sep ^ blocks_absorbed);
        blocks_absorbed++;

        if (blocks_absorbed < min_blocks_ct) {
            uint64_t dummy[16];
            std::memcpy(dummy, SPONGE_IV_16, sizeof(dummy));
            for (uint64_t b = blocks_absorbed; b < min_blocks_ct; ++b) {
                sponge1024_permute(dummy, domain_sep ^ b);
            }
            ART_SECURE_ZERO(dummy, sizeof(dummy));
        }

        std::vector<unsigned char> out;
        out.reserve(out_bytes);
        unsigned char blk[64];
        uint64_t sq_ctr = 0;
        while (out.size() < out_bytes) {
            for (int i = 0; i < 8; ++i) store_le64(blk + i * 8, s[i] ^ rotl64(s[i + 8], 29));
            size_t need = std::min<size_t>(64, out_bytes - out.size());
            out.insert(out.end(), blk, blk + need);
            if (out.size() < out_bytes) {
                sq_ctr++;
                sponge1024_permute(s, domain_sep ^ 0x53515545455A4500ULL ^ sq_ctr);
            }
        }

        if (!stream.empty()) ART_SECURE_ZERO(stream.data(), stream.size());
        ART_SECURE_ZERO(tail, sizeof(tail));
        ART_SECURE_ZERO(blk, sizeof(blk));
        ART_SECURE_ZERO(s, sizeof(s));
        return out;
    }

    inline uint64_t extraer_entropia_ignicion_hw() noexcept {
        uint64_t ent = GOLDEN_HEX;
        for (int i = 0; i < 512; ++i) {
#if defined(__x86_64__) || defined(_M_X64)
            _mm_lfence();
            uint64_t t1 = __rdtsc();
            _mm_lfence();
            uint64_t t2 = __rdtsc();
#else
            uint64_t t1 = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            uint64_t t2 = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
#endif
            ent = rotl64(ent, 7) ^ (t2 - t1);
        }
        uint64_t os_rnd = 0;
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&os_rnd), sizeof(os_rnd)) != 1) {
            int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) { ssize_t ig = read(fd, &os_rnd, sizeof(os_rnd)); (void)ig; close(fd); }
        }
        ent ^= os_rnd;
        ent = (ent ^ (ent >> 30)) * PRIME_DISP_1;
        ent = (ent ^ (ent >> 27)) * PRIME_DISP_2;
        return ent ^ (ent >> 31);
    }

    inline std::vector<unsigned char> sellar_aead_sponge1024(
        const unsigned char* plano, size_t plano_len,
        const unsigned char* clave, size_t clave_len,
        const unsigned char* ctx, size_t ctx_len
    ) {
        unsigned char rnd32[32];
        if (RAND_bytes(rnd32, sizeof(rnd32)) != 1) {
            int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) { ssize_t ig = read(fd, rnd32, sizeof(rnd32)); (void)ig; close(fd); }
        }
        unsigned char meta[16];
        uint64_t now_ns = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
        store_le64(meta, now_ns);
        store_le64(meta + 8, extraer_entropia_ignicion_hw());

        auto nonce16 = sponge1024_digest(0x4E4F4E43455F5635ULL, {
            {rnd32, 32}, {meta, 16}, {ctx, ctx_len}
        }, 16, 1);
        ART_SECURE_ZERO(rnd32, sizeof(rnd32));
        ART_SECURE_ZERO(meta, sizeof(meta));

        auto ks = sponge1024_digest(0x5241545F454E4335ULL, {
            {clave, clave_len}, {ctx, ctx_len}, {nonce16.data(), nonce16.size()}
        }, plano_len, 2);
        std::vector<unsigned char> ct(plano_len);
        for (size_t i = 0; i < plano_len; ++i) ct[i] = static_cast<unsigned char>(plano[i] ^ ks[i]);
        auto mac32 = sponge1024_digest(0x5241545F4D414335ULL, {
            {clave, clave_len}, {ctx, ctx_len}, {nonce16.data(), nonce16.size()}, {ct.data(), ct.size()}
        }, 32, 2);

        std::vector<unsigned char> out;
        out.reserve(4 + 16 + 32 + plano_len);
        out.insert(out.end(), {'R', '5', '8', 'A'});
        out.insert(out.end(), nonce16.begin(), nonce16.end());
        out.insert(out.end(), mac32.begin(), mac32.end());
        out.insert(out.end(), ct.begin(), ct.end());

        if (!ks.empty()) ART_SECURE_ZERO(ks.data(), ks.size());
        if (!ct.empty()) ART_SECURE_ZERO(ct.data(), ct.size());
        return out;
    }

    inline bool abrir_aead_sponge1024(
        const unsigned char* pkt, size_t pkt_len,
        const unsigned char* clave, size_t clave_len,
        const unsigned char* ctx, size_t ctx_len,
        std::vector<unsigned char>& plano_out
    ) {
        plano_out.clear();
        if (!pkt || pkt_len < 52 || std::memcmp(pkt, "R58A", 4) != 0) return false;
        const unsigned char* nonce16 = pkt + 4;
        const unsigned char* mac32 = pkt + 20;
        const unsigned char* ct = pkt + 52;
        size_t ct_len = pkt_len - 52;

        auto mac_calc = sponge1024_digest(0x5241545F4D414335ULL, {
            {clave, clave_len}, {ctx, ctx_len}, {nonce16, 16}, {ct, ct_len}
        }, 32, 2);
        bool ok = ct_eq_bytes(mac_calc.data(), mac_calc.size(), mac32, 32);
        ART_SECURE_ZERO(mac_calc.data(), mac_calc.size());
        if (!ok) return false;

        auto ks = sponge1024_digest(0x5241545F454E4335ULL, {
            {clave, clave_len}, {ctx, ctx_len}, {nonce16, 16}
        }, ct_len, 2);
        plano_out.resize(ct_len);
        for (size_t i = 0; i < ct_len; ++i) plano_out[i] = static_cast<unsigned char>(ct[i] ^ ks[i]);
        if (!ks.empty()) ART_SECURE_ZERO(ks.data(), ks.size());
        return true;
    }

    inline void post_cripto_cpp_once(double& out_sac_pct) {
        static std::once_flag once_flag;
        static double sac_cached = 0.0;
        std::call_once(once_flag, []() {
            std::vector<unsigned char> m1(4200);
            for (size_t i = 0; i < 4200; ++i) m1[i] = static_cast<unsigned char>((i * 37 + 11) & 0xFF);
            auto m2 = m1;
            m2[0] ^= 0x5A;
            m2[4095] ^= 0x5A;

            const unsigned char k_p[] = "K_POST";
            const unsigned char n_p[] = "N_POST";
            auto t1 = sponge1024_digest(0x47415033325F5635ULL, {{k_p, 6}, {n_p, 6}, {m1.data(), m1.size()}}, 32, 1);
            auto t2 = sponge1024_digest(0x47415033325F5635ULL, {{k_p, 6}, {n_p, 6}, {m2.data(), m2.size()}}, 32, 1);
            int diff = 0;
            for (size_t i = 0; i < 32; ++i) diff += __builtin_popcount(static_cast<unsigned int>(t1[i] ^ t2[i]));
            double sac = (static_cast<double>(diff) * 100.0) / 256.0;

            const unsigned char kt[] = "CLAVE_POST_B2B_V59";
            const unsigned char pt[] = "ESTADO_RATCHET_0123456789ABCDEF";
            const unsigned char ct_ctx[] = "CTX_B2B";
            auto pkt = sellar_aead_sponge1024(pt, sizeof(pt) - 1, kt, sizeof(kt) - 1, ct_ctx, sizeof(ct_ctx) - 1);
            std::vector<unsigned char> dec_ok, dec_bad;
            bool ok1 = abrir_aead_sponge1024(pkt.data(), pkt.size(), kt, sizeof(kt) - 1, ct_ctx, sizeof(ct_ctx) - 1, dec_ok);
            pkt.back() ^= 0x01;
            bool ok2 = abrir_aead_sponge1024(pkt.data(), pkt.size(), kt, sizeof(kt) - 1, ct_ctx, sizeof(ct_ctx) - 1, dec_bad);
            bool aead_ok = ok1 && !ok2 && dec_ok.size() == (sizeof(pt) - 1) && std::memcmp(dec_ok.data(), pt, dec_ok.size()) == 0;

            if (!dec_ok.empty()) ART_SECURE_ZERO(dec_ok.data(), dec_ok.size());
            if (t1 == t2 || sac < 34.0 || sac > 66.0 || !aead_ok) {
                throw std::runtime_error("FALLO_POST_SDK_CPP_V59");
            }
            sac_cached = sac;
        });
        out_sac_pct = sac_cached;
    }
} // namespace art_v59

class RiemannSDK {
private:
    std::mutex mtx_ratchet;
    char* api_key_buffer;
    char* ratchet_state_buffer;
    size_t api_key_length;
    char archivo_estado[256];
    gap32_int P_HEX, E_HEX, MOD_HEX;
    char base_host[128];
    char base_port[16];
    char huella_hardware[128];
    bool hardware_tpm_activo;
    int64_t delta_ms_chronos;
    std::string protocol_defecto;
    std::vector<std::string> cert_pins_hex;
    bool strict_shm;
    double post_sac_pct;

    static std::string json_escape_ascii(const std::string& input) {
        std::string out;
        out.reserve(input.size() + 16);
        size_t i = 0, n = input.size();
        while (i < n) {
            unsigned char c = static_cast<unsigned char>(input[i]);
            if (c == '"') { out += "\\\""; ++i; }
            else if (c == '\\') { out += "\\\\"; ++i; }
            else if (c == '\b') { out += "\\b"; ++i; }
            else if (c == '\f') { out += "\\f"; ++i; }
            else if (c == '\n') { out += "\\n"; ++i; }
            else if (c == '\r') { out += "\\r"; ++i; }
            else if (c == '\t') { out += "\\t"; ++i; }
            else if (c < 0x20) {
                char buf[7];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                out += buf; ++i;
            } else if (c < 0x80) {
                out.push_back(static_cast<char>(c)); ++i;
            } else {
                uint32_t cp = 0;
                if ((c & 0xE0) == 0xC0 && i + 1 < n) {
                    cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(input[i + 1]) & 0x3F);
                    i += 2;
                } else if ((c & 0xF0) == 0xE0 && i + 2 < n) {
                    cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(input[i + 1]) & 0x3F) << 6) | (static_cast<unsigned char>(input[i + 2]) & 0x3F);
                    i += 3;
                } else if ((c & 0xF8) == 0xF0 && i + 3 < n) {
                    cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(input[i + 1]) & 0x3F) << 12) | ((static_cast<unsigned char>(input[i + 2]) & 0x3F) << 6) | (static_cast<unsigned char>(input[i + 3]) & 0x3F);
                    i += 4;
                } else {
                    cp = c; ++i;
                }
                char buf[13];
                if (cp <= 0xFFFF) std::snprintf(buf, sizeof(buf), "\\u%04x", cp);
                else {
                    cp -= 0x10000;
                    std::snprintf(buf, sizeof(buf), "\\u%04x\\u%04x", 0xD800 | (cp >> 10), 0xDC00 | (cp & 0x3FF));
                }
                out += buf;
            }
        }
        return out;
    }

    static std::string normalizar_json_ascii(const char* payload, size_t payload_len) {
        std::string out;
        out.reserve(payload_len);
        size_t i = 0;
        while (i < payload_len) {
            unsigned char c = static_cast<unsigned char>(payload[i]);
            if (c < 0x80) { out.push_back(static_cast<char>(c)); ++i; }
            else {
                uint32_t cp = 0;
                if ((c & 0xE0) == 0xC0 && i + 1 < payload_len) {
                    cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(payload[i + 1]) & 0x3F);
                    i += 2;
                } else if ((c & 0xF0) == 0xE0 && i + 2 < payload_len) {
                    cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(payload[i + 1]) & 0x3F) << 6) | (static_cast<unsigned char>(payload[i + 2]) & 0x3F);
                    i += 3;
                } else if ((c & 0xF8) == 0xF0 && i + 3 < payload_len) {
                    cp = ((c & 0x07) << 18) | ((static_cast<unsigned char>(payload[i + 1]) & 0x3F) << 12) | ((static_cast<unsigned char>(payload[i + 2]) & 0x3F) << 6) | (static_cast<unsigned char>(payload[i + 3]) & 0x3F);
                    i += 4;
                } else { cp = c; ++i; }
                char buf[13];
                if (cp <= 0xFFFF) std::snprintf(buf, sizeof(buf), "\\u%04x", cp);
                else {
                    cp -= 0x10000;
                    std::snprintf(buf, sizeof(buf), "\\u%04x\\u%04x", 0xD800 | (cp >> 10), 0xDC00 | (cp & 0x3FF));
                }
                out += buf;
            }
        }
        return out;
    }

    bool verificar_enclave_tpm() {
        int fd = open("/dev/tpmrm0", O_RDONLY | O_CLOEXEC);
        if (fd < 0) fd = open("/dev/tpm0", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { close(fd); return true; }
        return false;
    }

    void derivar_sustrato_10hex(char out_10[11]) {
        std::string seed;
        std::ifstream f1("/etc/machine-id");
        if (f1.is_open()) { std::getline(f1, seed); f1.close(); }
        char hname[128] = {0};
        if (gethostname(hname, sizeof(hname) - 1) == 0) seed += std::string("|") + hname;
        gap32_int acc = P_HEX ^ E_HEX;
        for (size_t i = 0; i < std::min<size_t>(seed.size(), 128); ++i) {
            acc += static_cast<unsigned char>(seed[i]);
            acc = (acc * acc) % MOD_HEX;
        }
        bool all_zero = true;
        for (int i = 9; i >= 0; --i) {
            unsigned int nib = static_cast<unsigned int>(acc & 0x0F);
            out_10[i] = static_cast<char>((48 + nib) + (((9 - static_cast<int>(nib)) >> 31) & 1) * 39);
            if (nib != 0) all_zero = false;
            acc >>= 4;
        }
        out_10[10] = '\0';
        if (all_zero) std::strcpy(out_10, "1618033988");
        ART_SECURE_ZERO(&acc, sizeof(acc));
    }

    void extraer_identificador_hardware() {
        std::memset(huella_hardware, 0, sizeof(huella_hardware));
        struct ifreq ifr{}; struct ifconf ifc{}; char buf[1024]; int success = 0;
        int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_IP);
        if (sock != -1) {
            ifc.ifc_len = sizeof(buf); ifc.ifc_buf = buf;
            if (ioctl(sock, SIOCGIFCONF, &ifc) != -1) {
                struct ifreq* it = ifc.ifc_req; const struct ifreq* const end = it + (ifc.ifc_len / sizeof(struct ifreq));
                for (; it != end; ++it) {
                    std::strncpy(ifr.ifr_name, it->ifr_name, IFNAMSIZ - 1);
                    if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_LOOPBACK) && ioctl(sock, SIOCGIFHWADDR, &ifr) == 0) {
                        unsigned int or_mac = 0;
                        for (int k = 0; k < 5; ++k) or_mac |= static_cast<unsigned char>(ifr.ifr_hwaddr.sa_data[k]);
                        if (or_mac != 0) { success = 1; break; }
                    }
                }
            }
            close(sock);
        }
        char pcr_suffix[16] = {0};
        if (hardware_tpm_activo) {
            std::ifstream fpcr("/sys/class/tpm/tpm0/pcr-sha256/0");
            std::string pcr_line;
            if (fpcr.is_open() && std::getline(fpcr, pcr_line) && pcr_line.size() >= 8) {
                std::snprintf(pcr_suffix, sizeof(pcr_suffix), "-%.8s", pcr_line.c_str());
            }
        }
        if (success) {
            std::snprintf(huella_hardware, sizeof(huella_hardware), "0x%02x%02x%02x%02x%02x%s%s",
                (unsigned char)ifr.ifr_hwaddr.sa_data[0], (unsigned char)ifr.ifr_hwaddr.sa_data[1],
                (unsigned char)ifr.ifr_hwaddr.sa_data[2], (unsigned char)ifr.ifr_hwaddr.sa_data[3],
                (unsigned char)ifr.ifr_hwaddr.sa_data[4], (hardware_tpm_activo ? "-TPM2" : "-x86_64"), pcr_suffix);
        } else {
            char sub10[11];
            derivar_sustrato_10hex(sub10);
            std::snprintf(huella_hardware, sizeof(huella_hardware), "0x%s%s%s",
                sub10, (hardware_tpm_activo ? "-TPM2" : "-x86_64"), pcr_suffix);
        }
    }

    void cargar_ratchet_seguro() {
        std::memcpy(ratchet_state_buffer, api_key_buffer, api_key_length);
        int fd = open(archivo_estado, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
            close(fd);
            ratchet_tamper_detectado = true;
            if (strict_shm) throw std::runtime_error("KILL_SWITCH_RATCHET_SHM_PERMISOS");
            return;
        }
        size_t max_r = api_key_length + 64;
        std::vector<unsigned char> raw(max_r, 0);
        ssize_t n = read(fd, raw.data(), max_r);
        close(fd);
        if (n <= 0) return;
        raw.resize(static_cast<size_t>(n));

        if (raw.size() >= 52 && std::memcmp(raw.data(), "R58A", 4) == 0) {
            std::vector<unsigned char> plano;
            bool ok = art_v59::abrir_aead_sponge1024(
                raw.data(), raw.size(),
                reinterpret_cast<const unsigned char*>(api_key_buffer), api_key_length,
                reinterpret_cast<const unsigned char*>(huella_hardware), std::strlen(huella_hardware),
                plano
            );
            ART_SECURE_ZERO(raw.data(), raw.size());
            if (ok && plano.size() == api_key_length) {
                std::memcpy(ratchet_state_buffer, plano.data(), api_key_length);
                ART_SECURE_ZERO(plano.data(), plano.size());
                return;
            }
            if (!plano.empty()) ART_SECURE_ZERO(plano.data(), plano.size());
            ratchet_tamper_detectado = true;
            if (strict_shm) throw std::runtime_error("KILL_SWITCH_RATCHET_SHM_MAC");
            return;
        }
        if (raw.size() == api_key_length) {
            std::memcpy(ratchet_state_buffer, raw.data(), api_key_length);
        } else {
            ratchet_tamper_detectado = true;
            if (strict_shm) {
                ART_SECURE_ZERO(raw.data(), raw.size());
                throw std::runtime_error("KILL_SWITCH_RATCHET_SHM_CORRUPTO");
            }
        }
        ART_SECURE_ZERO(raw.data(), raw.size());
    }

    void guardar_ratchet_atomico() {
        auto pkt = art_v59::sellar_aead_sponge1024(
            reinterpret_cast<const unsigned char*>(ratchet_state_buffer), api_key_length,
            reinterpret_cast<const unsigned char*>(api_key_buffer), api_key_length,
            reinterpret_cast<const unsigned char*>(huella_hardware), std::strlen(huella_hardware)
        );
        std::string ruta_tmp = std::string(archivo_estado) + "." + std::to_string(getpid()) + ".tmp";
        int f_out = open(ruta_tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (f_out >= 0) {
            fchmod(f_out, 0600);
            ssize_t w = write(f_out, pkt.data(), pkt.size());
            fsync(f_out);
            close(f_out);
            if (w == static_cast<ssize_t>(pkt.size())) rename(ruta_tmp.c_str(), archivo_estado);
            else std::remove(ruta_tmp.c_str());
        }
        if (!pkt.empty()) ART_SECURE_ZERO(pkt.data(), pkt.size());
    }

    void precomputarMasaYClaveV4(const char* endpoint, const char* payload, size_t payload_len, gap32_int& out_est_txt, gap32_int& out_est_key_base) {
        unsigned char txt_padded[4096];
        std::memset(txt_padded, 0, 4096);
        size_t limite_txt = payload_len < 4096 ? payload_len : 4095;
        std::memcpy(txt_padded, payload, limite_txt);
        if (payload_len > 4095) {
            for (size_t i = 4095; i < payload_len; ++i) {
                size_t pos_f = i % 4095;
                unsigned char v = static_cast<unsigned char>((txt_padded[pos_f] ^ static_cast<unsigned char>(payload[i]) ^ ((i >> 8) & 0x7F)) & 0x7F);
                txt_padded[pos_f] = (v != 0) ? v : 0x01;
            }
        }
        out_est_txt = P_HEX;
        for (size_t i = 0; i < 4096; ++i) {
            out_est_txt += static_cast<unsigned int>(txt_padded[i]);
            out_est_txt = (out_est_txt * out_est_txt) % MOD_HEX;
        }
        unsigned char key_padded[256];
        std::memset(key_padded, 0, 256);
        bool usar_estatica = (std::strcmp(endpoint, "/v1/audit") == 0 ||
                              std::strncmp(endpoint, "/v1/admin/", 10) == 0 ||
                              std::strncmp(endpoint, "/v1/bastion/", 12) == 0 ||
                              std::strncmp(endpoint, "/v1/almacen_frio/", 17) == 0);
        if (usar_estatica) {
            size_t clean_len = 0;
            while (clean_len < api_key_length && api_key_buffer[clean_len] != '\0') ++clean_len;
            std::memcpy(key_padded, api_key_buffer, std::min<size_t>(256, clean_len));
        } else {
            std::memcpy(key_padded, ratchet_state_buffer, std::min<size_t>(256, api_key_length));
        }
        out_est_key_base = E_HEX;
        for (size_t i = 0; i < 256; ++i) {
            out_est_key_base += static_cast<unsigned int>(key_padded[i]);
            out_est_key_base = (out_est_key_base * out_est_key_base) % MOD_HEX;
        }
        ART_SECURE_ZERO(txt_padded, sizeof(txt_padded));
        ART_SECURE_ZERO(key_padded, sizeof(key_padded));
    }

    void sellarFirmaV4(gap32_int& est_txt, gap32_int& est_key_base, const char* nonce, bool hw_alterado, char out_firma[257]) {
        unsigned char nonce_padded[64];
        std::memset(nonce_padded, 0, 64);
        std::memcpy(nonce_padded, nonce, std::min<size_t>(64, std::strlen(nonce)));

        gap32_int est_key = est_key_base;
        for (size_t i = 0; i < 64; ++i) {
            est_key += static_cast<unsigned int>(nonce_padded[i]);
            est_key = (est_key * est_key) % MOD_HEX;
        }
        if (hw_alterado) est_key = (est_key + P_HEX) % MOD_HEX;

        gap32_int suma = est_txt + est_key;
        gap32_int colapso = (suma * suma) % MOD_HEX;
        for (int i = 255; i >= 0; --i) {
            int nib = static_cast<int>(colapso & 0x0F);
            out_firma[i] = static_cast<char>((48 + nib) + (((9 - nib) >> 31) & 1) * 39);
            colapso >>= 4;
        }
        out_firma[256] = '\0';

        ART_SECURE_ZERO(nonce_padded, sizeof(nonce_padded));
        ART_SECURE_ZERO(&est_txt, sizeof(est_txt));
        ART_SECURE_ZERO(&est_key_base, sizeof(est_key_base));
        ART_SECURE_ZERO(&est_key, sizeof(est_key));
        ART_SECURE_ZERO(&suma, sizeof(suma));
        ART_SECURE_ZERO(&colapso, sizeof(colapso));
    }

    static std::string desencapsular_chunked(const std::string& body) {
        std::string ensamblado;
        ensamblado.reserve(body.size());
        size_t cursor = 0, l_body = body.size();
        while (cursor < l_body) {
            size_t rn_idx = body.find("\r\n", cursor);
            if (rn_idx == std::string::npos) break;
            std::string tam_hex = body.substr(cursor, rn_idx - cursor);
            size_t sc = tam_hex.find(';');
            if (sc != std::string::npos) tam_hex = tam_hex.substr(0, sc);
            while (!tam_hex.empty() && (tam_hex.front() == ' ' || tam_hex.front() == '\t')) tam_hex.erase(tam_hex.begin());
            while (!tam_hex.empty() && (tam_hex.back() == ' ' || tam_hex.back() == '\t')) tam_hex.pop_back();
            if (tam_hex.empty()) break;
            char* endptr = nullptr;
            unsigned long tam_chunk = std::strtoul(tam_hex.c_str(), &endptr, 16);
            if (endptr == tam_hex.c_str() || tam_chunk == 0) break;
            size_t inicio_datos = rn_idx + 2;
            if (inicio_datos + tam_chunk > l_body) break;
            ensamblado.append(body, inicio_datos, tam_chunk);
            cursor = inicio_datos + tam_chunk + 2;
        }
        return !ensamblado.empty() ? ensamblado : body;
    }

    static std::string extraer_cabecera_ci(const std::string& hdrs, const std::string& nombre_lower) {
        size_t pos = 0;
        while (pos < hdrs.size()) {
            size_t fin = hdrs.find("\r\n", pos);
            std::string linea = (fin == std::string::npos) ? hdrs.substr(pos) : hdrs.substr(pos, fin - pos);
            size_t colon = linea.find(':');
            if (colon != std::string::npos) {
                std::string k = linea.substr(0, colon);
                std::transform(k.begin(), k.end(), k.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (k == nombre_lower) {
                    std::string v = linea.substr(colon + 1);
                    size_t st = v.find_first_not_of(" \t");
                    size_t en = v.find_last_not_of(" \t");
                    return (st == std::string::npos) ? "" : v.substr(st, en - st + 1);
                }
            }
            if (fin == std::string::npos) break;
            pos = fin + 2;
        }
        return "";
    }

    int conectar_tcp(int timeout_sec = 10) const {
        struct addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(base_host, base_port, &hints, &res) != 0 || !res) return -1;

        int sock = -1;
        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            sock = socket(p->ai_family, p->ai_socktype | SOCK_CLOEXEC, p->ai_protocol);
            if (sock < 0) continue;
            int flag = 1;
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
            struct timeval tv{timeout_sec, 0};
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (connect(sock, p->ai_addr, p->ai_addrlen) == 0) break;
            close(sock);
            sock = -1;
        }
        freeaddrinfo(res);
        return sock;
    }

    bool verificar_pin_tls(SSL* ssl) const {
        if (cert_pins_hex.empty()) return true;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509* cert = SSL_get1_peer_certificate(ssl);
#else
        X509* cert = SSL_get_peer_certificate(ssl);
#endif
        if (!cert) return false;
        unsigned char* der = nullptr;
        int der_len = i2d_X509(cert, &der);
        X509_free(cert);
        if (der_len <= 0 || !der) return false;

        auto dig = art_v59::sponge1024_digest(0x434552545F50494EULL, {{der, static_cast<size_t>(der_len)}}, 32, 1);
        OPENSSL_free(der);
        char pin_hex[65];
        art_v59::hex_encode_ct(dig.data(), 32, pin_hex);
        for (const auto& p : cert_pins_hex) {
            if (art_v59::ct_eq_bytes(reinterpret_cast<const unsigned char*>(pin_hex), 64,
                                     reinterpret_cast<const unsigned char*>(p.data()), p.size())) {
                return true;
            }
        }
        return false;
    }

    SSL* abrir_tunel_tls13(int sock, SSL_CTX** out_ctx) const {
        OPENSSL_init_ssl(0, nullptr);
        SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) return nullptr;
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

        SSL* ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); return nullptr; }
        SSL_set_fd(ssl, sock);
        SSL_set_tlsext_host_name(ssl, base_host);
        SSL_set1_host(ssl, base_host);

        if (SSL_connect(ssl) <= 0 || !verificar_pin_tls(ssl)) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return nullptr;
        }
        *out_ctx = ctx;
        return ssl;
    }

    static bool leer_respuesta_delimitada(SSL* ssl, int sock, std::chrono::steady_clock::time_point deadline, std::string& out_resp, std::string& err_code) {
        out_resp.clear();
        char buf[8192];
        size_t sep_idx = std::string::npos;
        long long expected_len = -1;
        bool is_chunked = false;

        while (true) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) { err_code = "TIMEOUT_TOTAL_TRANSPORTE"; return false; }
            auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            struct timeval tv{};
            tv.tv_sec = static_cast<time_t>(rem_ms / 1000);
            tv.tv_usec = static_cast<suseconds_t>((rem_ms % 1000) * 1000);
            if (tv.tv_sec == 0 && tv.tv_usec < 50000) tv.tv_usec = 50000;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            int bytes = SSL_read(ssl, buf, sizeof(buf));
            if (bytes <= 0) break;
            if (out_resp.size() + static_cast<size_t>(bytes) > art_v59::MAX_RESPONSE_BYTES) {
                ART_SECURE_ZERO(buf, sizeof(buf));
                err_code = "RESPUESTA_EXCEDE_COTA_16MB";
                return false;
            }
            out_resp.append(buf, static_cast<size_t>(bytes));
            if (sep_idx == std::string::npos) {
                sep_idx = out_resp.find("\r\n\r\n");
                if (sep_idx != std::string::npos) {
                    std::string hdrs = out_resp.substr(0, sep_idx);
                    std::string cl = extraer_cabecera_ci(hdrs, "content-length");
                    if (!cl.empty() && std::all_of(cl.begin(), cl.end(), [](unsigned char c) { return std::isdigit(c); })) {
                        expected_len = std::strtoll(cl.c_str(), nullptr, 10);
                    }
                    std::string te = extraer_cabecera_ci(hdrs, "transfer-encoding");
                    std::transform(te.begin(), te.end(), te.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    if (te.find("chunked") != std::string::npos) is_chunked = true;
                }
            }
            if (sep_idx != std::string::npos) {
                size_t body_len = out_resp.size() - (sep_idx + 4);
                if (expected_len >= 0 && body_len >= static_cast<size_t>(expected_len)) break;
                if (is_chunked && out_resp.size() >= 5 && out_resp.compare(out_resp.size() - 5, 5, "0\r\n\r\n") == 0) break;
            }
        }
        ART_SECURE_ZERO(buf, sizeof(buf));
        return true;
    }

public:
    bool ratchet_tamper_detectado = false;

    RiemannSDK(const RiemannSDK&) = delete;
    RiemannSDK& operator=(const RiemannSDK&) = delete;

    RiemannSDK(const char* key, size_t key_len, const char* url = "https://artriemann.com",
               const char* protocol = "GAP32-V5", const char* cert_pin_hex = "", bool strict_shm_in = false)
        : api_key_length(key_len), delta_ms_chronos(0), strict_shm(strict_shm_in), post_sac_pct(0.0) {
        art_v59::post_cripto_cpp_once(post_sac_pct);

        if (!key || key_len == 0) throw std::invalid_argument("VIOLACION ESTRUCTURAL: Credencial vacia.");
        if (!url || std::strlen(url) == 0) throw std::invalid_argument("DOCTRINA ZERO-TRUST: URL vacia.");
        std::string u(url);
        for (char c : u) {
            if (c == '\r' || c == '\n' || c == ' ' || c == '@' || c == '\0') {
                throw std::invalid_argument("DOCTRINA ZERO-TRUST: Caracteres prohibidos en URL.");
            }
        }
        size_t scheme_pos = u.find("://");
        if (scheme_pos != std::string::npos) {
            if (u.compare(0, 8, "https://") != 0) throw std::invalid_argument("DOCTRINA ZERO-TRUST: Solo esquema https:// permitido.");
            u = u.substr(8);
        }
        size_t slash_pos = u.find('/');
        if (slash_pos != std::string::npos) u = u.substr(0, slash_pos);
        std::string host_part = u, port_part = "443";
        size_t colon_pos = u.find(':');
        if (colon_pos != std::string::npos) { host_part = u.substr(0, colon_pos); port_part = u.substr(colon_pos + 1); }
        if (host_part.empty() || host_part.size() >= sizeof(base_host) || port_part.size() >= sizeof(base_port)) {
            throw std::invalid_argument("DOCTRINA ZERO-TRUST: Host de Gateway invalido.");
        }
        std::strncpy(base_host, host_part.c_str(), sizeof(base_host) - 1); base_host[sizeof(base_host) - 1] = '\0';
        std::strncpy(base_port, port_part.c_str(), sizeof(base_port) - 1); base_port[sizeof(base_port) - 1] = '\0';

        std::string p_in = protocol ? protocol : "GAP32-V5";
        std::transform(p_in.begin(), p_in.end(), p_in.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        protocol_defecto = (p_in == "GAP32-V4") ? "GAP32-V4" : "GAP32-V5";

        if (cert_pin_hex && std::strlen(cert_pin_hex) > 0) {
            std::stringstream ss(cert_pin_hex);
            std::string item;
            while (std::getline(ss, item, ',')) {
                size_t s = item.find_first_not_of(" \t"), e = item.find_last_not_of(" \t");
                if (s != std::string::npos) {
                    std::string pin = item.substr(s, e - s + 1);
                    std::transform(pin.begin(), pin.end(), pin.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    cert_pins_hex.push_back(pin);
                }
            }
        }

        api_key_buffer = static_cast<char*>(mmap(NULL, api_key_length + 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        ratchet_state_buffer = static_cast<char*>(mmap(NULL, api_key_length + 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        if (api_key_buffer == MAP_FAILED || ratchet_state_buffer == MAP_FAILED) std::_Exit(1);

        mlock(api_key_buffer, api_key_length + 1);
        mlock(ratchet_state_buffer, api_key_length + 1);
        std::memcpy(api_key_buffer, key, api_key_length); api_key_buffer[api_key_length] = '\0';
        ratchet_state_buffer[api_key_length] = '\0';

        P_HEX = gap32_int("0xF618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086");
        E_HEX = gap32_int("0xF718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328");
        MOD_HEX = gap32_int("0xF" + std::string(254, '0') + "1");

        gap32_int acc_tag = P_HEX;
        for (size_t i = 0; i < std::min<size_t>(64, api_key_length); ++i) {
            acc_tag += static_cast<unsigned char>(api_key_buffer[i]);
            acc_tag = (acc_tag * acc_tag) % MOD_HEX;
        }
        char key_tag[17] = {0};
        for (int i = 15; i >= 0; --i) {
            int nib = static_cast<int>(acc_tag & 0x0F);
            key_tag[i] = static_cast<char>((48 + nib) + (((9 - nib) >> 31) & 1) * 39);
            acc_tag >>= 4;
        }
        ART_SECURE_ZERO(&acc_tag, sizeof(acc_tag));
        std::snprintf(archivo_estado, sizeof(archivo_estado), "/dev/shm/art_cliente_%s.ram", key_tag);

        hardware_tpm_activo = verificar_enclave_tpm();
        extraer_identificador_hardware();
        cargar_ratchet_seguro();

        uint64_t r_seed = art_v59::extraer_entropia_ignicion_hw();
        RAND_seed(&r_seed, sizeof(r_seed));
    }

    explicit RiemannSDK(std::string_view key_view, const char* url = "https://artriemann.com",
                        const char* protocol = "GAP32-V5", const char* cert_pin_hex = "", bool strict_shm_in = false)
        : RiemannSDK(key_view.data(), key_view.size(), url, protocol, cert_pin_hex, strict_shm_in) {}

    ~RiemannSDK() { purgar_ram_proceso(); }

    static std::string forjar_mac_gap32_v5_hex(const std::string& txt, const std::string& key, const std::string& nonce) {
        auto tag = art_v59::sponge1024_digest(0x47415033325F5635ULL, {
            {reinterpret_cast<const unsigned char*>(key.data()), key.size()},
            {reinterpret_cast<const unsigned char*>(nonce.data()), nonce.size()},
            {reinterpret_cast<const unsigned char*>(txt.data()), txt.size()}
        }, 128, 64);
        char hex_out[257];
        art_v59::hex_encode_ct(tag.data(), 128, hex_out);
        ART_SECURE_ZERO(tag.data(), tag.size());
        return std::string(hex_out, 256);
    }

    static bool abrir_sobre_credencial_aead(const std::string& sobre_texto, const std::string& codigo_apertura,
                                            const std::string& corporacion, std::vector<char>& llave_out) {
        llave_out.clear();
        std::string limpio = sobre_texto;
        size_t pos_c = limpio.find(':');
        if (pos_c != std::string::npos) limpio = limpio.substr(pos_c + 1);
        size_t s = limpio.find_first_not_of(" \t\r\n"), e = limpio.find_last_not_of(" \t\r\n");
        if (s == std::string::npos) return false;
        limpio = limpio.substr(s, e - s + 1);

        std::vector<unsigned char> pkt, plano;
        if (!art_v59::hex_decode_ct(limpio.data(), limpio.size(), pkt)) return false;
        bool ok = art_v59::abrir_aead_sponge1024(
            pkt.data(), pkt.size(),
            reinterpret_cast<const unsigned char*>(codigo_apertura.data()), codigo_apertura.size(),
            reinterpret_cast<const unsigned char*>(corporacion.data()), corporacion.size(),
            plano
        );
        if (ok) llave_out.assign(plano.begin(), plano.end());
        if (!plano.empty()) ART_SECURE_ZERO(plano.data(), plano.size());
        return ok;
    }

    std::string post_diagnostico_local() const {
        std::ostringstream oss;
        oss << "{\"sdk\":\"cpp20\",\"version\":\"V5.9.1-SPONGE1024-AEAD-SHM\",\"protocolo_defecto\":\""
            << protocol_defecto << "\",\"post_ok\":true,\"sac_256_pct\":" << std::fixed << std::setprecision(2)
            << post_sac_pct << ",\"aead_ram_sellado\":true,\"ratchet_tamper_detectado\":"
            << (ratchet_tamper_detectado ? "true" : "false") << ",\"huella_hardware\":\""
            << json_escape_ascii(huella_hardware) << "\",\"chronos_delta_ms\":" << delta_ms_chronos << "}";
        return oss.str();
    }

    void purgar_ram_proceso() {
        if (api_key_buffer && api_key_buffer != MAP_FAILED) {
            ART_SECURE_ZERO(api_key_buffer, api_key_length + 1);
            munlock(api_key_buffer, api_key_length + 1);
            munmap(api_key_buffer, api_key_length + 1);
            api_key_buffer = nullptr;
        }
        if (ratchet_state_buffer && ratchet_state_buffer != MAP_FAILED) {
            ART_SECURE_ZERO(ratchet_state_buffer, api_key_length + 1);
            munlock(ratchet_state_buffer, api_key_length + 1);
            munmap(ratchet_state_buffer, api_key_length + 1);
            ratchet_state_buffer = nullptr;
        }
        ART_SECURE_ZERO(&P_HEX, sizeof(P_HEX));
        ART_SECURE_ZERO(&E_HEX, sizeof(E_HEX));
        ART_SECURE_ZERO(&MOD_HEX, sizeof(MOD_HEX));
    }

    void destruirLlave() {
        size_t klen = api_key_length;
        purgar_ram_proceso();
        int fd = open(archivo_estado, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                size_t sz = std::max<size_t>(static_cast<size_t>(st.st_size), klen + 64);
                std::vector<char> zeros(sz, 0);
                ssize_t ig = write(fd, zeros.data(), zeros.size()); (void)ig;
                fsync(fd);
            }
            close(fd);
        }
        std::remove(archivo_estado);
        std::string lock_path = std::string(archivo_estado) + ".lock";
        std::remove(lock_path.c_str());
    }

    void calibrar_reloj_chronos() {
        int sock = conectar_tcp(6);
        if (sock < 0) return;
        SSL_CTX* ctx = nullptr;
        SSL* ssl = abrir_tunel_tls13(sock, &ctx);
        if (!ssl) { close(sock); return; }

        char req[512];
        int r_len = std::snprintf(req, sizeof(req),
            "GET /v1/audit HTTP/1.1\r\nHost: %s\r\nX-Riemann-API-Key: %s\r\nConnection: close\r\n\r\n",
            base_host, api_key_buffer);

        int64_t t_start = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        SSL_write(ssl, req, r_len);
        ART_SECURE_ZERO(req, sizeof(req));

        char resp[4096];
        int n = SSL_read(ssl, resp, sizeof(resp) - 1);
        int64_t t_end = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        SSL_free(ssl); close(sock); SSL_CTX_free(ctx);

        if (n > 0) {
            resp[n] = '\0';
            std::string rs(resp, static_cast<size_t>(n));
            size_t eol = rs.find("\r\n");
            if (eol != std::string::npos && rs.substr(0, eol).find(" 200 ") != std::string::npos) {
                std::string chr = extraer_cabecera_ci(rs, "x-riemann-chronos");
                if (!chr.empty()) {
                    int64_t ts_srv = std::strtoll(chr.c_str(), nullptr, 10);
                    int64_t delta_cand = ts_srv - (t_start + ((t_end - t_start) / 2));
                    if (std::llabs(delta_cand) < 86400000LL) delta_ms_chronos = delta_cand;
                }
            }
        }
    }

    void ejecutar(const char* endpoint, const char* payload, size_t payload_len, const char* method, bool airGap,
                  std::vector<char>& out_response, const char* protocol_override = "") {
        out_response.clear();
        if (!method || (std::strcmp(method, "GET") != 0 && std::strcmp(method, "POST") != 0)) {
            const char* err = "{\"error\":\"METODO_NO_PERMITIDO\"}";
            out_response.assign(err, err + std::strlen(err));
            return;
        }
        if (!endpoint || endpoint[0] != '/' || std::strlen(endpoint) > 256 ||
            std::strstr(endpoint, "..") != nullptr || std::strpbrk(endpoint, "\r\n ") != nullptr) {
            const char* err = "{\"error\":\"ENDPOINT_INVALIDO\"}";
            out_response.assign(err, err + std::strlen(err));
            return;
        }

        std::lock_guard<std::mutex> lock(mtx_ratchet);
        std::string ruta_lock = std::string(archivo_estado) + ".lock";
        int fd_lock = open(ruta_lock.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd_lock >= 0) { fchmod(fd_lock, 0600); flock(fd_lock, LOCK_EX); }
        auto liberar_lock = [&]() {
            if (fd_lock >= 0) { flock(fd_lock, LOCK_UN); close(fd_lock); fd_lock = -1; }
        };

        cargar_ratchet_seguro();

        std::string norm_payload = (!payload || payload_len == 0) ? "vacio_absoluto" : normalizar_json_ascii(payload, payload_len);
        const char* base_ptr = norm_payload.c_str();
        size_t base_len = norm_payload.size();

        char braid_hex[17] = {0};
        std::vector<char> wrapped_payload;
        const char* data_ptr = base_ptr;
        size_t data_len = base_len;

        if (std::strcmp(method, "GET") != 0 && base_len > 0 && norm_payload != "vacio_absoluto") {
            unsigned char rnd_b[8];
            uint64_t j_ent = art_v59::extraer_entropia_ignicion_hw();
            std::memcpy(rnd_b, &j_ent, 8);
            if (hardware_tpm_activo) {
                int fd = open("/dev/hwrng", O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                    unsigned char hw8[8] = {0};
                    if (read(fd, hw8, 8) == 8) for (int k = 0; k < 8; ++k) rnd_b[k] ^= hw8[k];
                    close(fd);
                }
            }
            art_v59::hex_encode_ct(rnd_b, 8, braid_hex);
            ART_SECURE_ZERO(rnd_b, sizeof(rnd_b));

            const char* p1 = "{\"X-Braid\": \"";
            const char* p2 = "\", \"payload\": ";
            wrapped_payload.reserve(13 + 16 + 14 + base_len + 1);
            wrapped_payload.insert(wrapped_payload.end(), p1, p1 + 13);
            wrapped_payload.insert(wrapped_payload.end(), braid_hex, braid_hex + 16);
            wrapped_payload.insert(wrapped_payload.end(), p2, p2 + 14);
            wrapped_payload.insert(wrapped_payload.end(), base_ptr, base_ptr + base_len);
            wrapped_payload.push_back('}');
            data_ptr = wrapped_payload.data();
            data_len = wrapped_payload.size();
        }

        bool usar_estatica = (std::strcmp(endpoint, "/v1/audit") == 0 ||
                              std::strncmp(endpoint, "/v1/admin/", 10) == 0 ||
                              std::strncmp(endpoint, "/v1/bastion/", 12) == 0 ||
                              std::strncmp(endpoint, "/v1/almacen_frio/", 17) == 0);

        std::string proto_ef = (protocol_override && std::strlen(protocol_override) > 0) ? protocol_override : protocol_defecto;
        std::transform(proto_ef.begin(), proto_ef.end(), proto_ef.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        if (usar_estatica) proto_ef = "GAP32-V4";

        gap32_int est_txt, est_key_base;
        if (proto_ef != "GAP32-V5") {
            precomputarMasaYClaveV4(endpoint, data_ptr, data_len, est_txt, est_key_base);
        }

        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        int sock = conectar_tcp(10);
        if (sock < 0) {
            liberar_lock();
            const char* err = "{\"error\": \"FALLO_TCP_DNS\"}";
            out_response.assign(err, err + std::strlen(err));
            return;
        }
        SSL_CTX* ctx = nullptr;
        SSL* ssl = abrir_tunel_tls13(sock, &ctx);
        if (!ssl) {
            close(sock);
            liberar_lock();
            const char* err = "{\"error\": \"FALLO_TLS_O_PINNING\"}";
            out_response.assign(err, err + std::strlen(err));
            return;
        }

        auto now_sys = std::chrono::system_clock::now().time_since_epoch();
        int64_t ts_abs = std::chrono::duration_cast<std::chrono::milliseconds>(now_sys).count() + delta_ms_chronos;
        uint64_t cpu_rnd = art_v59::extraer_entropia_ignicion_hw();
        char nonce[65];
        std::snprintf(nonce, sizeof(nonce), "%lld-%016llx", static_cast<long long>(ts_abs), static_cast<unsigned long long>(cpu_rnd));

        char hw_saved[128];
        std::memcpy(hw_saved, huella_hardware, sizeof(hw_saved));
        extraer_identificador_hardware();
        bool hw_alterado = !art_v59::ct_eq_bytes(
            reinterpret_cast<const unsigned char*>(hw_saved), sizeof(hw_saved),
            reinterpret_cast<const unsigned char*>(huella_hardware), sizeof(huella_hardware)
        );
        std::memcpy(huella_hardware, hw_saved, sizeof(huella_hardware));

        char firma[257];
        if (proto_ef == "GAP32-V5") {
            std::vector<unsigned char> k_copy(
                reinterpret_cast<const unsigned char*>(ratchet_state_buffer),
                reinterpret_cast<const unsigned char*>(ratchet_state_buffer) + api_key_length
            );
            if (hw_alterado && !k_copy.empty()) k_copy[0] ^= 0xFF;
            const char* masa_ptr = (std::strcmp(method, "GET") == 0 || data_len == 0) ? "vacio_absoluto" : data_ptr;
            size_t masa_len = (std::strcmp(method, "GET") == 0 || data_len == 0) ? 14 : data_len;
            auto tag = art_v59::sponge1024_digest(0x47415033325F5635ULL, {
                {k_copy.data(), k_copy.size()},
                {reinterpret_cast<const unsigned char*>(nonce), std::strlen(nonce)},
                {reinterpret_cast<const unsigned char*>(masa_ptr), masa_len}
            }, 128, 64);
            art_v59::hex_encode_ct(tag.data(), 128, firma);
            ART_SECURE_ZERO(tag.data(), tag.size());
            if (!k_copy.empty()) ART_SECURE_ZERO(k_copy.data(), k_copy.size());
        } else {
            sellarFirmaV4(est_txt, est_key_base, nonce, hw_alterado, firma);
        }

        std::vector<char> ratchet_hex(api_key_length * 2 + 1, 0);
        art_v59::hex_encode_ct(reinterpret_cast<const unsigned char*>(ratchet_state_buffer), api_key_length, ratchet_hex.data());

        char braid_header[64] = {0};
        if (braid_hex[0] != '\0') std::snprintf(braid_header, sizeof(braid_header), "X-Braid: %s\r\n", braid_hex);
        char content_headers[128] = {0};
        if (std::strcmp(method, "GET") != 0) {
            std::snprintf(content_headers, sizeof(content_headers), "Content-Type: application/json\r\nContent-Length: %zu\r\n", data_len);
        }

        char header_buf[4096];
        int h_len = std::snprintf(header_buf, sizeof(header_buf),
            "%s %s HTTP/1.1\r\nHost: %s\r\n%s%s"
            "X-Riemann-API-Key: %s\r\nX-Riemann-Ratchet-State: %s\r\n"
            "X-GAP32-Signature: %s\r\nX-Riemann-Nonce: %s\r\n"
            "X-GAP32-Hardware: %s\r\n%s%s%sConnection: close\r\n\r\n",
            method, endpoint, base_host, content_headers, braid_header,
            api_key_buffer, ratchet_hex.data(), firma, nonce, huella_hardware,
            (proto_ef == "GAP32-V5" ? "X-Riemann-Protocol: GAP32-V5\r\n" : ""),
            (hardware_tpm_activo ? "X-Riemann-TPM-Enclave: Verified\r\n" : ""),
            (airGap ? "X-Riemann-Air-Gap: True\r\n" : "")
        );

        SSL_write(ssl, header_buf, h_len);
        if (std::strcmp(method, "GET") != 0) SSL_write(ssl, data_ptr, static_cast<int>(data_len));

        ART_SECURE_ZERO(header_buf, sizeof(header_buf));
        ART_SECURE_ZERO(firma, sizeof(firma));
        ART_SECURE_ZERO(nonce, sizeof(nonce));
        ART_SECURE_ZERO(ratchet_hex.data(), ratchet_hex.size());
        if (!wrapped_payload.empty()) ART_SECURE_ZERO(wrapped_payload.data(), wrapped_payload.size());

        std::string resp_str, read_err;
        bool read_ok = leer_respuesta_delimitada(ssl, sock, deadline, resp_str, read_err);
        SSL_free(ssl); close(sock); SSL_CTX_free(ctx);

        if (!read_ok) {
            liberar_lock();
            std::string err_json = "{\"error\":\"" + read_err + "\"}";
            out_response.assign(err_json.begin(), err_json.end());
            return;
        }

        size_t body_idx = resp_str.find("\r\n\r\n");
        if (body_idx == std::string::npos) {
            liberar_lock();
            const char* err = "{\"error\":\"RESPUESTA_HTTP_INCOMPLETA\"}";
            out_response.assign(err, err + std::strlen(err));
            return;
        }
        std::string hdrs = resp_str.substr(0, body_idx);
        std::string body = resp_str.substr(body_idx + 4);

        int status_code = 0;
        size_t sp1 = hdrs.find(' ');
        if (sp1 != std::string::npos) status_code = std::atoi(hdrs.c_str() + sp1 + 1);

        std::string chr_val = extraer_cabecera_ci(hdrs, "x-riemann-chronos");
        if (!chr_val.empty()) {
            int64_t ts_srv = std::strtoll(chr_val.c_str(), nullptr, 10);
            int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            int64_t delta_cand = ts_srv - now_ms;
            if (std::llabs(delta_cand) < 86400000LL) delta_ms_chronos = delta_cand;
        }

        std::string te_val = extraer_cabecera_ci(hdrs, "transfer-encoding");
        std::transform(te_val.begin(), te_val.end(), te_val.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (te_val.find("chunked") != std::string::npos) body = desencapsular_chunked(body);

        if (status_code != 200) {
            liberar_lock();
            std::string det = !body.empty() ? body : "\"KILL_SWITCH_OPACO\"";
            std::string err_json = "{\"error\": \"RECHAZO_CAPA_CERO\", \"status\": " + std::to_string(status_code) + ", \"detalle\": " + det + "}";
            out_response.assign(err_json.begin(), err_json.end());
            return;
        }

        if (!usar_estatica) {
            std::string sig_srv = extraer_cabecera_ci(hdrs, "x-gap32-signature");
            std::string krein_srv = extraer_cabecera_ci(hdrs, "x-riemann-krein-metric");
            if (!art_v59::es_hex_estricto(sig_srv, 64, 256) || krein_srv != "0.50000000") {
                liberar_lock();
                const char* err_at = "{\"error\": \"DISONANCIA_ATESTACION_SERVIDOR\", \"detalle\": \"Falta sello de atestacion mutua L2.\"}";
                out_response.assign(err_at, err_at + std::strlen(err_at));
                return;
            }
        }

        std::string r_hex = extraer_cabecera_ci(hdrs, "x-riemann-ratchet");
        if (r_hex.size() == 64) {
            std::vector<unsigned char> r_bytes;
            if (art_v59::hex_decode_ct(r_hex.data(), 64, r_bytes) && r_bytes.size() == 32) {
                for (size_t i = 0; i < api_key_length; ++i) ratchet_state_buffer[i] ^= static_cast<char>(r_bytes[i % 32]);
                ART_SECURE_ZERO(r_bytes.data(), r_bytes.size());
                guardar_ratchet_atomico();
            }
        }

        liberar_lock();
        out_response.assign(body.begin(), body.end());
    }

    std::string ejecutar(const std::string& endpoint, const std::string& payload, const std::string& method = "POST", bool airGap = false) {
        std::vector<char> out;
        ejecutar(endpoint.c_str(), payload.c_str(), payload.size(), method.c_str(), airGap, out);
        return std::string(out.begin(), out.end());
    }

    // --- 13 MOTORES SOBERANOS ---
    void Riemann_Mat(const std::vector<std::string>& matriz, bool airGap, std::vector<char>& out) {
        if (matriz.empty()) throw std::invalid_argument("DISONANCIA IEEE-754: Vector vacio.");
        std::string p = "{\"datos\":[";
        for (size_t i = 0; i < matriz.size(); ++i) {
            if (matriz[i].empty() || matriz[i].size() > 64) throw std::invalid_argument("DISONANCIA IEEE-754: Longitud invalida.");
            size_t idx = 0;
            double v = std::stod(matriz[i], &idx);
            if (idx != matriz[i].size() || !std::isfinite(v)) throw std::invalid_argument("DISONANCIA IEEE-754: Valor no finito bloqueado.");
            if (i > 0) p += ",";
            p += "\"" + json_escape_ascii(matriz[i]) + "\"";
        }
        p += "]}";
        ejecutar("/v1/oraculo", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Cripto(const std::string& msg, bool airGap, std::vector<char>& out) {
        std::string p = "{\"msg\":\"" + json_escape_ascii(msg) + "\"}";
        ejecutar("/v1/cripto", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Vault(const std::string& b64, bool airGap, std::vector<char>& out) {
        std::string p = "{\"archivo_base64\":\"" + json_escape_ascii(b64) + "\"}";
        ejecutar("/v1/vault", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Blok(const std::vector<std::string>& tx, bool airGap, std::vector<char>& out) {
        std::string p = "{\"tx\":[";
        for (size_t i = 0; i < tx.size(); ++i) { if (i > 0) p += ","; p += "\"" + json_escape_ascii(tx[i]) + "\""; }
        p += "]}";
        ejecutar("/v1/por", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Vortice(const std::string& b64, bool airGap, std::vector<char>& out) {
        std::string p = "{\"archivo_base64\":\"" + json_escape_ascii(b64) + "\"}";
        ejecutar("/v1/vortice", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Firm(const std::string& b64, bool airGap, std::vector<char>& out) {
        std::string p = "{\"documento_base64\":\"" + json_escape_ascii(b64) + "\"}";
        ejecutar("/v1/firm", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Fin(bool airGap, std::vector<char>& out) { ejecutar("/v1/rng", "vacio_absoluto", 14, "GET", airGap, out); }
    void Riemann_Signature(const std::string& semilla, bool airGap, std::vector<char>& out) {
        std::string p = "{\"semilla\":\"" + json_escape_ascii(semilla) + "\"}";
        ejecutar("/v1/diofantica", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Spectra(const std::string& trama, bool airGap, std::vector<char>& out) {
        std::string p = "{\"trama\":\"" + json_escape_ascii(trama) + "\"}";
        ejecutar("/v1/spectra", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Chronos(const std::string& nodo, bool airGap, std::vector<char>& out) {
        std::string p = "{\"nodo\":\"" + json_escape_ascii(nodo) + "\"}";
        ejecutar("/v1/chronos", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_ZK(const std::string& cipher, bool airGap, std::vector<char>& out) {
        std::string p = "{\"cipher\":\"" + json_escape_ascii(cipher) + "\"}";
        ejecutar("/v1/zk_audit", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Nexus(const std::string& bio, bool airGap, std::vector<char>& out) {
        std::string p = "{\"telemetria_bio\":\"" + json_escape_ascii(bio) + "\"}";
        ejecutar("/v1/nexus", p.c_str(), p.size(), "POST", airGap, out);
    }
    void Riemann_Supra(bool airGap, std::vector<char>& out) { ejecutar("/v1/supra", "vacio_absoluto", 14, "POST", airGap, out); }
    void Auditoria(std::vector<char>& out) { ejecutar("/v1/audit", "vacio_absoluto", 14, "GET", false, out); }

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    void PQ_Keygen(const std::string& modo, int altura, std::vector<char>& out) {
        std::string m = modo.empty() ? "xmss" : modo;
        std::string p = "{\"altura\":" + std::to_string(altura) + ",\"modo\":\"" + json_escape_ascii(m) + "\"}";
        ejecutar("/v1/pq/keygen", p.c_str(), p.size(), "POST", false, out);
    }
    void PQ_Sign(const std::string& mensaje, const std::string& private_key, const std::string& public_key,
                 const std::string& modo, const std::string& leaf_index, std::vector<char>& out) {
        std::string m = modo.empty() ? "xmss" : modo;
        std::string leaf = (leaf_index.empty() || leaf_index == "auto") ? "\"auto\"" : leaf_index;
        std::string p = "{\"leaf_index\":" + leaf + ",\"mensaje\":\"" + json_escape_ascii(mensaje)
            + "\",\"modo\":\"" + json_escape_ascii(m) + "\",\"private_key\":\"" + json_escape_ascii(private_key)
            + "\",\"public_key\":\"" + json_escape_ascii(public_key) + "\"}";
        ejecutar("/v1/pq/sign", p.c_str(), p.size(), "POST", false, out);
    }
    void PQ_Verify(const std::string& mensaje, const std::string& firma, const std::string& public_key,
                   const std::string& modo, std::vector<char>& out) {
        std::string m = modo.empty() ? "xmss" : modo;
        std::string p = "{\"firma\":\"" + json_escape_ascii(firma) + "\",\"mensaje\":\"" + json_escape_ascii(mensaje)
            + "\",\"modo\":\"" + json_escape_ascii(m) + "\",\"public_key\":\"" + json_escape_ascii(public_key) + "\"}";
        ejecutar("/v1/pq/verify", p.c_str(), p.size(), "POST", false, out);
    }
    void Blok_Cifrar(const std::string& datos, const std::string& hash_anterior, std::vector<char>& out) {
        std::string ha = hash_anterior.empty() ? "GENESIS" : hash_anterior;
        std::string p = "{\"datos\":\"" + json_escape_ascii(datos) + "\",\"hash_anterior\":\"" + json_escape_ascii(ha) + "\"}";
        ejecutar("/v1/blok/cifrar", p.c_str(), p.size(), "POST", false, out);
    }
    void Blok_Descifrar_AEAD(const std::string& cifrado_hex, const std::string& sello_bloque,
                             const std::string& hash_anterior, std::vector<char>& out) {
        std::string ha = hash_anterior.empty() ? "GENESIS" : hash_anterior;
        std::string p = "{\"cifrado_hex\":\"" + json_escape_ascii(cifrado_hex) + "\",\"hash_anterior\":\""
            + json_escape_ascii(ha) + "\",\"sello_bloque\":\"" + json_escape_ascii(sello_bloque) + "\"}";
        ejecutar("/v1/blok/descifrar_aead", p.c_str(), p.size(), "POST", false, out);
    }
};
