# Arroyo Riemann Technologies SpA (ART SpA) — GAP-32 V6.6 Open Verification, Cryptanalysis Challenge & B2B SDK Suite

Public reference specification, self-verifiable **5-Tier Open Cryptanalysis Challenge** (strict C11 `-Wall -Wextra -Werror -Wpedantic`, zero external dependencies), reproducible Known Answer Tests (`KAT-01` & reduced-round vectors `R = 1, 2, 4, 8, 12, 24`), constant-time benchmarks, dual-regime 10 MB binary samples, and 8 bit-exact B2B client SDKs for the **GAP-32 / Sponge-1024** sovereign post-quantum architecture.

---

## Public Archival & Standardization Anchors

| Registry / Standard | Persistent Identifier & Link |
| :--- | :--- |
| **IANA Enterprise OID** | `PEN 67975` — `1.3.6.1.4.1.67975` (`.1.1` Sponge-1024, `.1.4` Blok AEAD) |
| **IETF Internet-Draft** | [`draft-arroyo-gap32-sponge1024-00`](https://datatracker.ietf.org/doc/draft-arroyo-gap32-sponge1024/) |
| **Zenodo Archive (CERN / OpenAIRE)** | [`DOI: 10.5281/zenodo.24571813`](https://doi.org/10.5281/zenodo.24571813) |
| **Software Heritage (UNESCO / Inria)** | `swh:1:dir:0672eb45ebc01662114db245ed8b50224bca5052` |
| **Principal Architect ORCID** | [`0009-0009-1426-094X`](https://orcid.org/0009-0009-1426-094X) |
| **Industrial Property & IPR** | `PCT/CL2026/050192` · `INAPI 202601451` · `INAPI 202601456` · IETF BCP 79 (RAND) — see [`PATENT_NOTICE.md`](./PATENT_NOTICE.md) |
| **Repository License** | [`MIT License`](./LICENSE) (open for unrestricted audit, research & cryptanalysis) |

---

## Open 5-Tier Cryptanalysis Challenge (`Sponge-1024` & `W20`)

Following Kerckhoffs's principle, we invite independent cryptanalysts, academic teams, and security auditors to attack our table-free constant-time primitives directly. Full formal rules, exact bit-level equations, and MILP/SAT specifications are documented in **[`CRYPTANALYSIS_CHALLENGE.md`](./CRYPTANALYSIS_CHALLENGE.md)**.

| Tier | Target Primitive | Concrete Cryptanalytic Goal |
| :---: | :--- | :--- |
| **Tiers 1–2** | `Sponge-1024` (`R = 1, 2, 4, 8, 12, 24`) | Reduced-round or full-round collision, preimage, distinguisher, or MILP/SAT differential/linear trail beating generic bounds. |
| **Tier 3** | `Blok AEAD V6 + W20` (`SL_16(Z/2^64Z)`) | Key recovery on the frozen ciphertext, AEAD forgery, or structural weakness in the unimodular integer layer `W20`. |
| **Tier 4** | `XMSS-D1024` (Hash-Based PQC) | Existential signature forgery on the target message or verification bypass under 1-bit signature tampering. |
| **Tier 5** | Constant-Time & Implementation | Timing leak (`abs(t) >= 4.5` on batched symmetric Dudect), cache leak, or memory-safety bug in the strict C11 suite. |

### 1-Command Reproducible Verification (Native C11 or Deterministic Docker)

```bash
# Option A — Native Linux (GCC / Clang, 0 external dependencies)
cd verificacion_empirica/cryptanalysis_challenge
make test

# Option B — Deterministic Container (ASan/UBSan + full test suite)
docker build -t art-gap32-verify .
docker run --rm art-gap32-verify
```

---

## Core Open Primitives (Zero Commercial Algorithms, Constant-Time O(1))

- **`Sponge-1024`:** 1024-bit ARX-multiplicative permutation (`r = 512`, `c = 512`, 24 bijective rounds, 0 lookup tables / 0 S-boxes, constant-time `O(1)` leveled to 64 blocks).
- **`W20` Pre-Diffusion:** Exact unimodular integer layer in `SL_16(Z/2^64Z)` (0 tables, 0 multipliers).
- **`GAP32-V5` MAC & `Blok AEAD V6`:** 128-byte keyed-first framed sponge MAC (`KAT-01` verified across all 8 languages) and authenticated encryption.
- **`XMSS-D1024` / `WOTS-D1024`:** Conservative stateful hash-based post-quantum signatures (`49 B` public key at `h = 4`, `2,276 B` signature, atomic OTS anti-reuse, aligned with RFC 8391 / NSA CNSA 2.0).

> **Scope Note:** Enterprise deployment binaries (`art_scada_daemon` Linux kernel confinement wrapper and synthesized FPGA RTL cores) are proprietary B2B modules maintained separately and are **not** included in this open verification repository.

---

## Repository Structure

- [`CRYPTANALYSIS_CHALLENGE.md`](./CRYPTANALYSIS_CHALLENGE.md) — Formal 5-Tier Open Cryptanalysis Challenge, security claims, and reporting rules.
- [`Dockerfile`](./Dockerfile) — Deterministic container build for reproducible verification (`-Wall -Wextra -Werror -Wpedantic`, `ASan/UBSan`).
- [`LICENSE`](./LICENSE) & [`PATENT_NOTICE.md`](./PATENT_NOTICE.md) — MIT License and transparent IETF BCP 79 patent disclosure.
- `verificacion_empirica/cryptanalysis_challenge/` — Standalone strict-C11 challenge harness, reduced-round `KAT` verifiers (`R = 1, 2, 4, 8, 12, 24`), `Makefile`, and MILP/SAT formal spec.

- `verificacion_empirica/cryptanalysis_audit/` — Reproducible Python Z3 64-bit SMT, OR-Tools CP-SAT, truncated/impossible differential, boomerang quartet, integral cube, rotational, and linear audit scripts and reports (Stages B, C.1 & C.2).
- `verificacion_empirica/`:
  - `sponge1024_kat_w20_v6.c` — Bit-exact KATs (`4, 8, 12, 24` rounds) + `W20` unimodular bijection (`0/16` error).
  - `riemann_qday_breaking_demo.cpp` — Live RSA key recovery vs. standalone post-quantum `XMSS-D1024` sign/verify and 1-bit tamper rejection.
  - `riemann_pq_security_verifier.cpp` — 128-bit integer Cassini-Hurwitz (`0/60` error), Dudect/Welch constant-time check, and Shor vs. Grover/BHT margins.
  - `riemann_por_krein_verifier.cpp` & `riemann_chronos_jitter_verifier.cpp` — Nanosecond `O(1)` latency and monotonic clock-jitter verifiers.
  - `Riemann-Spectra-Evaluator.cpp` & `riemann_qday_auditor.cpp` — Independent black-box binary evaluators.
  - `muestra_caos_10mb.bin` (`H = 7.999982 bits/B`) & `muestra_invarianza_10mb.bin` + `SHA256SUMS.txt`.
- `sdks_v59/` — 8 bit-exact B2B client SDKs (`Python`, `C++20`, `Rust`, `Go`, `Java 22`, `C# .NET 8`, `Node.js`, `PHP 8.2`) and `MANUAL_OFICIAL_INTEGRACION_ART.html`.

### Additional Empirical Verification Commands

```bash
cd verificacion_empirica
sha256sum -c SHA256SUMS.txt
gcc -std=c11 -O3 -Wall -Wextra -Werror -Wpedantic sponge1024_kat_w20_v6.c -o kat_v6 && ./kat_v6
g++ -std=c++20 -O3 riemann_qday_breaking_demo.cpp -o qday_demo && ./qday_demo
g++ -std=c++20 -O3 riemann_pq_security_verifier.cpp -o pq_ver && ./pq_ver
g++ -std=c++20 -O3 riemann_por_krein_verifier.cpp -o por_ver && ./por_ver
g++ -std=c++20 -O3 riemann_chronos_jitter_verifier.cpp -o chr_ver && ./chr_ver
```

---

## Independent Audits, Responsible Disclosure & Contact

Full statistical reports (`PractRand 1 GB`, `TestU01 SmallCrush`, `Dieharder`, `ent`) and technical documentation are permanently archived at [`https://doi.org/10.5281/zenodo.24571813`](https://doi.org/10.5281/zenodo.24571813).

- **Cryptanalysis, Security Audits & Academic Inquiries:** `contacto@artriemann.com`
- **Website:** [`https://artriemann.com`](https://artriemann.com)
