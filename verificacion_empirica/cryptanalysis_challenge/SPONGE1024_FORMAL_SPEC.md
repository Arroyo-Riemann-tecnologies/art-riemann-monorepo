# Sponge-1024 & W20 — Formal Mathematical Specification for MILP / SAT Cryptanalysis

**Archival DOI:** `https://doi.org/10.5281/zenodo.24571813`  
**IETF Internet-Draft:** `https://datatracker.ietf.org/doc/draft-arroyo-gap32-sponge1024/`

## 1. State, Constants & Domain Initialization
- **State:** $S = (s_0, s_1, \dots, s_{15}) \in (\mathbb{Z}/2^{64}\mathbb{Z})^{16}$ ($4 \times 4$ row-major matrix; 512-bit rate $s_0 \dots s_7$, 512-bit capacity $s_8 \dots s_{15}$).
- **Dispersion & Squeeze Constants:**
  - $\Phi_{64} = \texttt{0x9e3779b97f4a7c15}$, $P_1 = \texttt{0xbf58476d1ce4e5b9}$, $P_2 = \texttt{0x94d049bb133111eb}$.
  - $C_{\text{sq}} = \texttt{0x53515545455a4500}$, challenge hash domain $D_{\text{hash}} = \texttt{0x47415033325f5635}$.
- **Nothing-Up-My-Sleeve Initial Vector (`IV[0..15]`):**

| Lane | Hex Value | Lane | Hex Value |
| :--- | :--- | :--- | :--- |
| `IV[0]` ($\phi^{-1}$) | `0x9e3779b97f4a7c15` | `IV[8]` ($\sqrt{7}$) | `0xa54ff53a5f1d36f1` |
| `IV[1]` ($e$) | `0xb7e151628aed2a6b` | `IV[9]` ($\sqrt{11}$) | `0x510e527fade682d1` |
| `IV[2]` ($\pi$) | `0x243f6a8885a308d3` | `IV[10]` ($\sqrt{13}$) | `0x9b05688c2b3e6c1f` |
| `IV[3]` ($\sqrt{2}$) | `0x6a09e667f3bcc908` | `IV[11]` ($\sqrt{17}$) | `0x1f83d9abfb41bd6b` |
| `IV[4]` ($\sqrt{3}$) | `0xbb67ae8584caa73b` | `IV[12]` ($\sqrt{19}$) | `0x5be0cd19137e2179` |
| `IV[5]` ($\sqrt{5}$) | `0x3c6ef372fe94f82b` | `IV[13]` ($\sqrt{23}$) | `0xcbbb9d5dc1059ed8` |
| `IV[6]` ($\gamma$) | `0x93c467e37db0c7a4` | `IV[14]` ($\sqrt{29}$) | `0x629a292a367cd507` |
| `IV[7]` ($\ln 2$) | `0xb17217f7d1cf79ac` | `IV[15]` ($\sqrt{31}$) | `0x9159015a3070dd17` |

- **Capacity Domain Binding:** $s \leftarrow \text{IV}$, $s_{12} \leftarrow s_{12} \oplus D$, $s_{15} \leftarrow s_{15} \oplus \text{rotl}_{64}(D, 31) \oplus \Phi_{64}$.
- **Round Constants** for round $r \in \{0, \dots, R-1\}$ and tweak $T$:
  $$\text{rc}_i^{(r)} = T \oplus \bigl(\Phi_{64} \cdot (4r + i + 1) \bmod 2^{64}\bigr), \quad i \in \{0,1,2,3\}.$$

## 2. Bijective Quarter-Round `mix4(a, b, c, d, rc)`
All additions and multiplications are modulo $2^{64}$; $\lll$ denotes 64-bit left rotation:
1. $a \leftarrow a + (b \oplus \text{rc}), \quad d \leftarrow (d \oplus a) \lll 32$
2. $c \leftarrow c + d, \quad b \leftarrow (b \oplus c) \lll 24$
3. $a \leftarrow ((a + b) \cdot P_1) \bmod 2^{64}, \quad a \leftarrow a \oplus (a \gg 31), \quad d \leftarrow (d \oplus a) \lll 16$
4. $c \leftarrow ((c + d) \cdot P_2) \bmod 2^{64}, \quad c \leftarrow c \oplus (c \gg 29), \quad b \leftarrow (b \oplus c) \lll 7$

## 3. Full Round Structure (`R = 1, 2, 4, 8, 12, 24`)
1. **Column Step:** `mix4(s[i], s[i+4], s[i+8], s[i+12], rc_i)` for $i = 0,1,2,3$.
2. **Diagonal Step:** `mix4(s[0], s[5], s[10], s[15], rc_0 <<< 19)`, `mix4(s[1], s[6], s[11], s[12], rc_1 <<< 29)`, `mix4(s[2], s[7], s[8], s[13], rc_2 <<< 37)`, `mix4(s[3], s[4], s[9], s[14], rc_3 <<< 47)`.
3. **Cyclic Row Shift:** $(R_0, R_1, R_2, R_3) \leftarrow (R_1, R_2, R_3, R_0)$.

## 4. Padding, Absorption & Capacity-Mixed Squeezing
- Partition input bytes into 64-byte little-endian blocks $m_0 \dots m_{B-1}$ with `pad10*1` (`tail[rem] = 0x80`, `tail[63] ^= 0x01`).
- Prior to absorbing final block $B-1$, fold total byte length: $s_{13} \leftarrow s_{13} \oplus (L_{\text{total}} \cdot \Phi_{64})$.
- For each block $j \in \{0, \dots, B-1\}$: XOR $m_j$ into $s_0 \dots s_7$ and apply $\Pi_{1024}^{(R)}(S; D \oplus j)$.
- **Squeezing:** Output word $w_i = s_i \oplus (s_{i+8} \lll 29)$ for $i \in \{0, \dots, 7\}$ (first 4 words = 256-bit digest); multi-block squeezing steps via $\Pi_{1024}(S; D \oplus C_{\text{sq}} \oplus (t+1))$.

## 5. Unimodular Pre-Diffusion Layer `W20` ($\mathrm{SL}_{16}(\mathbb{Z}/2^{64}\mathbb{Z})$)
$$y_{m-1} \equiv \sum_{k=1}^{m} \left\lfloor\frac{m}{k}\right\rfloor x_{k-1} \pmod{2^{64}}, \quad 1 \le m \le 16, \qquad \det(L_{16}) = 1.$$
Exact inverse $U_{16} = L_{16}^{-1}$ uses Möbius coefficients $\mu(k/r) - \mu(k/(r+1))$ (0 hardware multipliers).

## 6. Expected Format for Differential / Linear / MILP Submissions
Submit: (i) input/output differences $(\Delta_{\text{in}}, \Delta_{\text{out}})$ in 16 hex 64-bit words, (ii) exact round count $R$, (iii) proven trail weight $-\log_2 p$, and (iv) standalone verification script (Python/C/Sage/MILP model) to `contacto@artriemann.com`.
