# Arroyo Riemann Technologies SpA (ART SpA) — GAP-32 V5.9 Public Verification & B2B SDK Suite

Public verification artifacts, reproducible Known Answer Tests (KATs), live Q-Day RSA-vs-XMSS-D1024 demonstration, constant-time C/C++20 benchmarks, dual-regime 10 MB binary samples, and the 8 bit-exact B2B client SDKs for the **GAP-32 V5.9** sovereign post-quantum cryptographic architecture.

- **Industrial Property:** International application `PCT/CL2026/050192` (RO/CL, filed 2026-11-23), `INAPI 202601451`, and `INAPI 202601456`.
- **Core Primitives (Zero Commercial Algorithms, Constant-Time O(1)):** `Sponge-1024` (24 bijective ARX-Diophantine rounds, `c = 512` bits), `GAP32-V5` 128-byte keyed-first MAC, `XMSS-D1024` / `WOTS-D1024` hash-based PQ signatures (`PK = 49 B`, `Sig(H=4) = 2,276 B`), `Blok AEAD`, RAM-locked `R58A` ratchet (`mlock` + `PROT_NONE`), and `art_scada_daemon` (`fexecve`, `Landlock`, `seccomp-bpf`).

## Repository Structure

- `sdks_v59/` — 8 bit-exact B2B SDKs (Python, C++20, Rust, Go, Java 22, C# .NET 8, Node.js, PHP 8.2) and `MANUAL_OFICIAL_INTEGRACION_ART.html`.
- `verificacion_empirica/`:
  - `riemann_qday_breaking_demo.cpp` — Live RSA key recovery (Shor period/continued-fractions) vs. standalone post-quantum `XMSS-D1024` sign/verify and 1-bit tamper rejection.
  - `sponge1024_kat_w20_v6.c` — Bit-exact KATs (4, 8, 12, 24 rounds) + `W20 SL_16(Z/2^64Z)` unimodular bijection (`0/16` errors).
  - `riemann_pq_security_verifier.cpp` — 128-bit integer Cassini-Hurwitz (`0/80` errors), Dudect/Welch constant-time audit, and Shor vs. Grover/BHT quantum security margins.
  - `riemann_por_krein_verifier.cpp` — Real nanosecond O(1) latency benchmark for `Sponge-1024` 24R + Krein projection.
  - `riemann_chronos_jitter_verifier.cpp` — Monotonic clock jitter + O(N) tridiagonal spectral watchdog (`W24-W25`).
  - `Riemann-Spectra-Evaluator.cpp` & `riemann_qday_auditor.cpp` — Independent black-box binary evaluators (`mmap`, 500-dec Boost).
  - `muestra_caos_10mb.bin` (`H = 7.999982 bits/B`, 256/256 unique bytes) & `muestra_invarianza_10mb.bin` (`H = 3.294664 bits/B`, 11/256 unique bytes).
  - `SHA256SUMS.txt` — Reproducible SHA-256 checksums.

## Reproducible Verification

```bash
cd verificacion_empirica
sha256sum -c SHA256SUMS.txt
gcc -std=c11 -O3 -march=native sponge1024_kat_w20_v6.c -o kat_v6 && ./kat_v6
g++ -std=c++20 -O3 riemann_qday_breaking_demo.cpp -o qday_demo && ./qday_demo
g++ -std=c++20 -O3 riemann_pq_security_verifier.cpp -o pq_ver && ./pq_ver
g++ -std=c++20 -O3 riemann_por_krein_verifier.cpp -o por_ver && ./por_ver
g++ -std=c++20 -O3 riemann_chronos_jitter_verifier.cpp -o chr_ver && ./chr_ver
```

## Independent Cryptanalysis & Contact

Empirical reports (`ent`, `dieharder` zero-rewind, `PractRand 1 GB`, `TestU01 SmallCrush`) and uncut live demonstration are archived in Zenodo. Reduced-round cryptanalysis and academic inquiries: `contacto@artriemann.com`.
