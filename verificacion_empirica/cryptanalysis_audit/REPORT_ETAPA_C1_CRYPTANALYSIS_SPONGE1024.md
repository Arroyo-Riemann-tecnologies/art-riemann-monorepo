# ART SpA — Reporte Criptoanálisis Profundo Etapa C.1 (Sponge-1024)

- **OID IANA:** `1.3.6.1.4.1.67975.1.1` (PEN 67975) | **Semilla reproducible:** `67975`
- **Principio:** Solo verdad matemática, cero simulaciones, cero algoritmos comerciales.

## C1. Encadenamiento Multi-Ronda del Bypass BN=3 (14 bits)
- Estados probados: `50,000` | Bypass exactos en Columna 0: `5`
- **Hallazgo real en R=1 (Distinguidor Diferencial Truncado, p=2^-14):** `min_lanes_activos = 4/16` (`12/16` palabras = `768` bits intactos en R=1; `min_HW = 112/1024`).
- **Destrucción total en R=2:** `min_lanes_activos = 16/16` (`100%` del estado activo; `min_HW = 499/1024` bits).

## C2. Criptoanálisis Lineal (36 pares de máscaras estructuradas, N=4.096)
- **R=1:** `max|correlacion| = 0.03760` (`z = 2.41`, ruido esperado `~1/sqrt(N) = 0.01562`).
- **R=2:** `max|correlacion| = 0.03369` (`z = 2.16`, ruido esperado `~1/sqrt(N) = 0.01562`).

## C3. Criptoanálisis Integral / Cubos (Zero-Sum en R=1, 2, 3)
- **Cubo 2^8 en R=1:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 511/1024`.
- **Cubo 2^8 en R=2:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 511/1024`.
- **Cubo 2^8 en R=3:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 508/1024`.
- **Cubo 2^12 en R=1:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 510/1024`.
- **Cubo 2^12 en R=2:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 517/1024`.
- **Cubo 2^12 en R=3:** `palabras_suma_cero = 0/16` | `HW(XOR_sum) = 534/1024`.

## C4. Criptoanálisis Rotacional (N=1.000 estados/caso, R=1 y R=2)
- **rot= 1, R=1:** `min_HW = 454/1024` | `mean_HW = 511.56/1024` (`49.96%`).
- **rot= 1, R=2:** `min_HW = 467/1024` | `mean_HW = 512.66/1024` (`50.06%`).
- **rot= 7, R=1:** `min_HW = 462/1024` | `mean_HW = 512.25/1024` (`50.02%`).
- **rot= 7, R=2:** `min_HW = 448/1024` | `mean_HW = 512.00/1024` (`50.00%`).
- **rot=16, R=1:** `min_HW = 460/1024` | `mean_HW = 512.88/1024` (`50.09%`).
- **rot=16, R=2:** `min_HW = 459/1024` | `mean_HW = 512.38/1024` (`50.04%`).
- **rot=32, R=1:** `min_HW = 459/1024` | `mean_HW = 512.17/1024` (`50.02%`).
- **rot=32, R=2:** `min_HW = 443/1024` | `mean_HW = 512.69/1024` (`50.07%`).

**Tiempo total de ejecución real:** `2.70 s` | **Estado:** `COMPLETADO (0 errores)`.
