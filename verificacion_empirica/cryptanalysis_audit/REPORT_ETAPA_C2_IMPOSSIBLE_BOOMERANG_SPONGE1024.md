# ART SpA — Reporte Criptoanálisis Profundo Etapa C.2 (Sponge-1024)

- **OID IANA:** `1.3.6.1.4.1.67975.1.1` (PEN 67975) | **Semilla reproducible:** `67975`
- **Alcance:** Biyectividad inversa 24R, Diferenciales Imposibles (Miss-in-the-Middle), Cuartetos Boomerang y Sondeo Lineal `mix4`.

## C2.1 Biyectividad Inversa Completa (24 Rondas) y Rama Inversa de `mix4_inv`
- **Permutación completa 24 rondas (`E^-1(E(S)) == S`):** `50/50 PASS` (biyección exacta verificada sobre 1.024 bits).
- **Rama inversa de 1 palabra en `mix4_inv` (`[a,b,c,d]`):** `[3, 3, 4, 4]` (mínimo `3/4` -> `BN_bwd_single = 4`).

## C2.2 Búsqueda Exhaustiva de Diferenciales Imposibles (Miss-in-the-Middle)
- **1.0 rondas (2 medias rondas):** `256/256` diferenciales imposibles de 1 palabra.
- **1.5 rondas (3 medias rondas):** `256/256` diferenciales imposibles de 1 palabra.
- **2.0 rondas (4 medias rondas):** `0/256` diferenciales imposibles de 1 palabra.
- **2.5 rondas (5 medias rondas):** `0/256` diferenciales imposibles de 1 palabra.
- **3.0 rondas (6 medias rondas):** `0/256` diferenciales imposibles de 1 palabra.

## C2.3 Ataque Boomerang con Cuartetos Reales (`N=2.000`, `alpha=beta=1<<63 en s[0]`)
- **R=1:** `retornos_exactos = 189/2000` | `palabras_cero_media = 10.164/16` | `min_HW = 1/1024` | `mean_HW = 53.13/1024`.
- **R=2:** `retornos_exactos = 0/2000` | `palabras_cero_media = 0.000/16` | `min_HW = 464/1024` | `mean_HW = 511.59/1024`.
- **R=3:** `retornos_exactos = 0/2000` | `palabras_cero_media = 0.000/16` | `min_HW = 460/1024` | `mean_HW = 512.40/1024`.

## C2.4 Sondeo Lineal de 1 Bit sobre `mix4_biyectivo` Aislado (784 pares, N=16.384)
- **Máxima correlación observada en 1 solo quarter-round:** `|correlacion| = 0.02539` (`z = 3.25`, par `in[lane=2,bit=24] -> out[lane=0,bit=15]`).

**Tiempo total de ejecución real:** `4.82 s` | **Estado:** `COMPLETADO (0 errores)`.
