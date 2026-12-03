# GAP-32 V6.6 / Sponge-1024 — Open Global Cryptanalysis Challenge (Kerckhoffs Standard)

**Sponsor:** Arroyo Riemann Technologies SpA (ART SpA) — Rancagua, Chile  
**Industrial Property:** `PCT/CL2026/050192`, `INAPI 202601451`, `INAPI 202601456`  
**Archival Specification (Zenodo DOI):** `https://doi.org/10.5281/zenodo.24571813`  
**IETF Internet-Draft:** `https://datatracker.ietf.org/doc/draft-arroyo-gap32-sponge1024/`  
**Coordinated Disclosure:** `contacto@artriemann.com`

---

## 1. Structure & Zero-Trust Verification Standard

Following international cryptanalytic benchmarks (SHA-3 Zoo, Keccak Crunch Contest, NIST PQC), this challenge is **fully open, deterministic, and self-verifiable**:

* **Standalone C11 Verifiers (`-Wall -Wextra -Werror -Wpedantic`, zero dependencies):** Located in `verificacion_empirica/cryptanalysis_challenge/` with one-command validation (`make test`).
* **Formal MILP/SAT Spec:** `SPONGE1024_FORMAL_SPEC.md` provides exact round equations for automated differential/linear solvers (Gurobi, Z3, CryptoMiniSat).
* **Local Self-Audit Baseline:** Differential (`N=2,048`), BIC, and Cube/Integral tests (`d=8, 12`) show `SAC-1024 = 50.04%` and `0` zero-words from `R = 1` onward, with `0/5,000` bijection inversion errors.

## 2. Tiered Challenge Targets (`R = 1, 2, 4, 8, 12, 24` + `Blok AEAD` + `XMSS-D1024` + `Timing/FPGA`)

| Tier | Target | Winning Criterion (Automatically Verifiable) |
| :---: | :--- | :--- |
| **Tier 1A (Entry)** | `Sponge-1024` at **`R = 1` or `R = 2`** rounds | Practical 128-bit truncated collision (`./sponge1024_challenge_verifier check-collision <R> m1 m2`), preimage, or formal MILP/SAT differential/linear trail better than generic. |
| **Tier 1B (Reduced)** | `Sponge-1024` at **`R = 4` or `R = 8`** rounds | Practical collision, preimage, integral/zero-sum distinguisher, or differential/linear trail with probability `> 2^-128`. |
| **Tier 2 (Mid-Round)** | `Sponge-1024` at **`R = 12`** rounds | Any shortcut distinguisher, collision (`< 2^256`), or preimage (`< 2^512`). |
| **Tier 3 (Full 24R AEAD)** | **`Blok AEAD V6`** (`Sponge-1024` 24R + `W20`) | Recover plaintext matching SHA-256 commitment `b80a6b8dfeb521040ab8b32f...` from `challenge_tier3_blok_aead_v6.bin` or forge a valid `(ct, mac)` pair via `blok_aead_challenge_verifier`. |
| **Tier 4 (PQ Signature)** | **`XMSS-D1024`** (`H = 4`, `PK = 49 B`, `Sig = 2,276 B`) | Existential forgery of a valid signature for `"FORGED_XMSS_D1024_ART_SPA_2026"` under `challenge_tier4_xmss_d1024.json` (`PK = 044152545f584d53535f4348...`) passing `xmss_challenge_verifier`. |
| **Tier 5 (Side-Channel)** | C11 Reference Implementation (proprietary Artix-7 RTL audited under NDA) | Reproducible key-dependent timing leak (`abs(t) > 4.5` bare-metal Dudect in `timing_challenge_verifier`) or BRAM/cache side-channel leak. |

## 3. Quick Start & Official Reference Vectors

```bash
cd verificacion_empirica/cryptanalysis_challenge
make test
```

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
  ./sponge1024_challenge_verifier hash <R> <mensaje>
  ./sponge1024_challenge_verifier check-collision <R> <msg1> <msg2>
```

## 4. Academic & Commercial Recognition (Open Non-Monetary Incentives)

1. **Formal Co-Authorship & Hall of Fame:** The first researcher(s) submitting a verified break on Tiers 1A–5 receive credit in the official ART SpA Security Hall of Fame and co-authorship invitation on the updated IACR ePrint / Zenodo cryptanalysis report.
2. **Sovereign Signed Certificate:** Official recognition certificate signed under ART SpA's `XMSS-D1024` root public key.
3. **Perpetual Enterprise License:** Free perpetual commercial/academic license of the GAP-32 V6.6 B2B suite.

## 5. Submission Rules

1. Provide a self-contained reproducible proof-of-concept (C/C++/Python/Sage/MILP) and complexity proof.
2. Submit privately via `contacto@artriemann.com` under a standard 90-day coordinated disclosure window (or immediate joint publication for Tier 1A–2 reduced-round results).
