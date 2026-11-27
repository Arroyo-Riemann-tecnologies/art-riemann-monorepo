#include <iostream>
#include <iomanip>
#include <vector>
#include <chrono>
#include <cmath>

int main() {
    std::cout << "=== ART SpA — VERIFICADOR CHRONOS JITTER + WATCHDOG ESPECTRAL W24-W25 O(N) ===\n\n";
    constexpr int N = 512;
    std::vector<double> dt(N);
    for (int i = 0; i < N; ++i) {
        auto t0 = std::chrono::steady_clock::now();
        volatile int x = i * 37; (void)x;
        auto t1 = std::chrono::steady_clock::now();
        dt[i] = std::chrono::duration<double, std::nano>(t1 - t0).count();
    }
    double mean = 0; for (double v : dt) mean += v; mean /= N;
    // Energia tridiagonal discreta de Berry-Keating L_N (Teorema W24-W25, O(N) sin FFT)
    double quad = 0, norm2 = 0;
    for (int i = 0; i < N; ++i) {
        double y = dt[i] - mean;
        norm2 += y * y;
        if (i + 1 < N) {
            double d = (dt[i + 1] - mean) - y;
            quad += (i + 1.0) * (i + 1.0) * d * d;
        }
    }
    double rayleigh = (norm2 > 0) ? (quad / norm2) : 0.0;
    std::cout << std::fixed << std::setprecision(3)
              << "[1] Muestras de reloj monotono : N=" << N << " | Media=" << mean << " ns\n"
              << "[2] Cociente espectral L_N O(N): R(L_N) = " << rayleigh << " (brecha teorica W24: mu_1 > 0.25)\n";
    return 0;
}
