# Sponge-1024 & W20 — Formal Mathematical Specification for MILP / SAT Cryptanalysis

## 1. State & Constants
- State: $S = (s_0, s_1, \dots, s_{15}) \in (\mathbb{Z}/2^{64}\mathbb{Z})^{16}$ ($4 \times 4$ matrix, rate $r = 512$ bits in $s_0 \dots s_7$, capacity $c = 512$ bits in $s_8 \dots s_{15}$).
- Constants: $\Phi_{64} = \texttt{0x9e3779b97f4a7c15}$, $P_1 = \texttt{0xbf58476d1ce4e5b9}$, $P_2 = \texttt{0x94d049bb133111eb}$.
- Round constants for round $r \in \{0, \dots, R-1\}$ and domain tag $D$:
  $$\text{rc}_i^{(r)} = D \oplus \bigl(\Phi_{64} \cdot (4r + i + 1) \bmod 2^{64}\bigr), \quad i \in \{0,1,2,3\}.$$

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

## 4. Unimodular Pre-Diffusion Layer `W20` ($\mathrm{SL}_{16}(\mathbb{Z}/2^{64}\mathbb{Z})$)
$$y_{m-1} \equiv \sum_{k=1}^{m} \left\lfloor\frac{m}{k}\right\rfloor x_{k-1} \pmod{2^{64}}, \quad 1 \le m \le 16, \qquad \det(L_{16}) = 1.$$
Exact inverse $U_{16} = L_{16}^{-1}$ uses Möbius coefficients $\mu(k/r) - \mu(k/(r+1))$.

## 5. Expected Format for Differential / Linear / MILP Submissions
Submit: (i) input/output differences $(\Delta_{\text{in}}, \Delta_{\text{out}})$ in 16 hex 64-bit words, (ii) exact round count $R$, (iii) proven trail weight $-\log_2 p$, and (iv) standalone verification script (Python/C/Sage/MILP model).
