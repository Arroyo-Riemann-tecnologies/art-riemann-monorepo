# GAP-32 V5.9 / Sponge-1024 — Open Global Cryptanalysis Challenge (Kerckhoffs Standard)

**Sponsor:** Arroyo Riemann Technologies SpA (ART SpA) — Rancagua, Chile  
**Industrial Property:** `PCT/CL2026/050192`, `INAPI 202601451`, `INAPI 202601456`  
**Coordinated Disclosure:** `contacto@artriemann.com`

---

## 1. Structure & Zero-Trust Verification Standard

Following international cryptanalytic benchmarks (SHA-3 Zoo, Keccak Crunch Contest, NIST PQC), this challenge is **fully open, deterministic, and self-verifiable**:
* **Reference Verifier:** `verificacion_empirica/cryptanalysis_challenge/sponge1024_challenge_verifier.c` (C11 standalone, 0 dependencies, `-Wall -Wextra -Werror`).
* **Self-Audit Baseline:** Local differential (`N=2,048`), BIC, and Cube/Integral attacks (`d=8, 12`) already show `SAC-1024 = 50.04%` and `0` zero-words from `R = 1` onward, with `0/5,000` inversion errors. External formal differential/linear/MILP/SAT cryptanalysis is explicitly invited.

## 2. Tiered Challenge Targets (`R = 1, 2, 4, 8, 12, 24` + `XMSS-D1024` + `FPGA`)

| Tier | Target | Winning Criterion (Automatically Verifiable) |
| :---: | :--- | :--- |
| **Tier 1A (Entry)** | `Sponge-1024` at **`R = 1` or `R = 2`** rounds | Practical 128-bit truncated collision (`./challenge_verifier check-collision <R> m1 m2`), preimage, or formal MILP/SAT differential/linear trail with complexity strictly below generic. |
| **Tier 1B (Reduced)** | `Sponge-1024` at **`R = 4` or `R = 8`** rounds | Practical collision, preimage, integral/zero-sum distinguisher, or trail with probability $> 2^{-128}$. |
| **Tier 2 (Mid-Round)** | `Sponge-1024` at **`R = 12`** rounds | Any shortcut distinguisher, collision ($< 2^{256}$), or preimage ($< 2^{512}$). |
| **Tier 3 (Full 24R)** | Full **`Sponge-1024` (24R)** / `Blok AEAD` | Collision ($< 2^{256}$), preimage ($< 2^{512}$), MAC forgery, or plaintext recovery without key. |
| **Tier 4 (PQ Sign)** | **`XMSS-D1024`** (`PK = 49 B`, Height 3/4) | Existential forgery of a valid signature for `"FORGED_XMSS_D1024_ART_SPA_2026"` under public key `0358ce606a88e0b381246e6bcd6fc96f0300c507c8d124296c4be3987f36bd5c6c68d9f25da9d03e415882e323420006da`. |
| **Tier 5 (Side-Channel)** | C11 FFI & RTL `gap32_rcore_axis.sv` | Reproducible key-dependent timing leak (`|t| > 4.5` bare-metal Dudect) or BRAM/cache side-channel leak. |

## 3. Official Reference Vectors (`sponge1024_challenge_verifier.c`)

```text
=== ART SpA — SPONGE-1024 CHALLENGE OFFICIAL REFERENCE VECTORS (R=1,2,4,8,12,24) ===
Input: "ART_SPA_GAP32_SPONGE1024_OPEN_CHALLENGE_2026"

  [R =  1] Digest-256 = f09b9e0ef71cde1de26268fd49513a45152370e64ee1e57299842e1dbb9555a2
  [R =  2] Digest-256 = 805f09ffd9635315a8634d2a8e7bc3f18c356cffca493865d975eb3c9ec16397
  [R =  4] Digest-256 = 67d0e8cf4d824e21d5dfc93f961f51cd991670ea13e13d7645e547cc13a43eaa
  [R =  8] Digest-256 = d26b56379d8b849630a102329086f9fb45f14aa1978b89a19c0752db74ce8467
  [R = 12] Digest-256 = 4b00ced70379b5552cc6f4417aa3a547f3d205c576a176952a522e65b7abe11d
  [R = 24] Digest-256 = ecd6f9e3215950982379ebe263e0ffab2dd310ffbff6727d02a4299e82dc56df

Comandos de verificacion:
  ./challenge_verifier hash <R> <mensaje>
  ./challenge_verifier check-collision <R> <msg1> <msg2>
4. Academic & Commercial Recognition (Open Non-Monetary Incentives)
Formal Co-Authorship & Hall of Fame: First verified break on Tiers 1A–5 earns credit in the official ART SpA Security Hall of Fame and co-authorship invitation on the IACR ePrint / Zenodo cryptanalysis paper.

Sovereign Signed Certificate: Recognition certificate signed under ART SpA's XMSS-D1024 root public key.

Perpetual Enterprise License: Free perpetual commercial/academic license of GAP-32 V5.9 / V6.0.
