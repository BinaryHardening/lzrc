// Statistical constant-time regression test (dudect-style Welch's t-test).
// Verifies that constant_time_equal and ML-KEM-1024 decapsulation (valid vs
// corrupted ciphertext triggering FIPS 203 implicit rejection) do not exhibit
// a gross timing side-channel.

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

double welch_t_trimmed(vector<double>& a, vector<double>& b) {
    sort(a.begin(), a.end());
    sort(b.begin(), b.end());
    // Trim top/bottom 10% to suppress OS scheduling jitter on shared runners.
    const size_t trim_a = a.size() / 10;
    const size_t trim_b = b.size() / 10;
    const size_t na = a.size() - 2 * trim_a;
    const size_t nb = b.size() - 2 * trim_b;

    double mean_a = 0.0;
    for (size_t i = trim_a; i < a.size() - trim_a; ++i) mean_a += a[i];
    mean_a /= static_cast<double>(na);

    double mean_b = 0.0;
    for (size_t i = trim_b; i < b.size() - trim_b; ++i) mean_b += b[i];
    mean_b /= static_cast<double>(nb);

    double var_a = 0.0;
    for (size_t i = trim_a; i < a.size() - trim_a; ++i) {
        const double d = a[i] - mean_a;
        var_a += d * d;
    }
    var_a /= static_cast<double>(na - 1);

    double var_b = 0.0;
    for (size_t i = trim_b; i < b.size() - trim_b; ++i) {
        const double d = b[i] - mean_b;
        var_b += d * d;
    }
    var_b /= static_cast<double>(nb - 1);

    const double denom = sqrt(var_a / static_cast<double>(na) + var_b / static_cast<double>(nb));
    if (denom <= 1e-9) {
        return 0.0;
    }
    return fabs(mean_a - mean_b) / denom;
}

void test_constant_time_equal_timing() {
    array<byte, 32> ref{};
    array<byte, 32> eq{};
    array<byte, 32> neq{};
    for (size_t i = 0; i < 32; ++i) {
        ref[i] = static_cast<byte>(i * 7 + 3);
        eq[i] = ref[i];
        neq[i] = ref[i];
    }
    neq[0] ^= byte{0x80}; // first-byte mismatch

    volatile bool sink = false;
    constexpr size_t batches = 200;
    constexpr size_t reps = 500;
    vector<double> t_eq;
    vector<double> t_neq;
    t_eq.reserve(batches);
    t_neq.reserve(batches);

    // Warm-up
    for (size_t r = 0; r < 200; ++r) {
        sink = constant_time_equal(ref, eq) ^ constant_time_equal(ref, neq);
    }

    uint64_t lcg = 0x9e3779b97f4a7c15ULL;
    for (size_t b = 0; b < batches * 2; ++b) {
        lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
        const bool pick_eq = ((lcg >> 33) & 1ULL) == 0ULL;
        const auto& target = pick_eq ? eq : neq;

        const auto start = chrono::steady_clock::now();
        bool acc = false;
        for (size_t r = 0; r < reps; ++r) {
            acc ^= constant_time_equal(ref, target);
        }
        const auto end = chrono::steady_clock::now();
        sink = acc;

        const double ns = static_cast<double>(
            chrono::duration_cast<chrono::nanoseconds>(end - start).count());
        if (pick_eq) t_eq.push_back(ns);
        else t_neq.push_back(ns);
    }

    const double t_stat = welch_t_trimmed(t_eq, t_neq);
    printf("constant_time_equal Welch |t| = %.2f (samples=%zu/%zu)\n",
           t_stat, t_eq.size(), t_neq.size());
    CHECK_MESSAGE(t_stat < 10.0, "constant_time_equal exhibited significant timing difference");
    (void)sink;
}

void test_mlkem_decapsulate_implicit_rejection_timing() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());
    auto enc = mlkem1024_encapsulate(kp->public_key);
    CHECK(enc.has_value());

    MlKemCiphertext bad_ct = enc->ciphertext;
    bad_ct[0] ^= byte{0xFF};
    bad_ct[777] ^= byte{0x5A};

    // Sanity check: implicit rejection still returns a 32-byte secret, different from valid
    auto ss_good = mlkem1024_decapsulate(enc->ciphertext, kp->secret_key.as_span());
    auto ss_bad = mlkem1024_decapsulate(bad_ct, kp->secret_key.as_span());
    CHECK(ss_good.has_value());
    CHECK(ss_bad.has_value());
    CHECK(!constant_time_equal(ss_good->as_span(), ss_bad->as_span()));

    volatile uint8_t sink = 0;
    constexpr size_t batches = 120;
    vector<double> t_good;
    vector<double> t_bad;
    t_good.reserve(batches);
    t_bad.reserve(batches);

    // Warm-up
    for (size_t i = 0; i < 16; ++i) {
        auto r = mlkem1024_decapsulate(enc->ciphertext, kp->secret_key.as_span());
        sink ^= static_cast<uint8_t>(r->data()[0]);
    }

    uint64_t lcg = 0x243f6a8885a308d3ULL;
    for (size_t b = 0; b < batches * 2; ++b) {
        lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
        const bool pick_good = ((lcg >> 33) & 1ULL) == 0ULL;
        const auto& ct = pick_good ? enc->ciphertext : bad_ct;

        const auto start = chrono::steady_clock::now();
        auto r = mlkem1024_decapsulate(ct, kp->secret_key.as_span());
        const auto end = chrono::steady_clock::now();
        sink ^= static_cast<uint8_t>(r->data()[0]);

        const double ns = static_cast<double>(
            chrono::duration_cast<chrono::nanoseconds>(end - start).count());
        if (pick_good) t_good.push_back(ns);
        else t_bad.push_back(ns);
    }

    const double t_stat = welch_t_trimmed(t_good, t_bad);
    printf("mlkem1024_decapsulate (valid vs implicit-reject) Welch |t| = %.2f (samples=%zu/%zu)\n",
           t_stat, t_good.size(), t_bad.size());
    CHECK_MESSAGE(t_stat < 10.0, "mlkem1024_decapsulate exhibited significant timing difference");
    (void)sink;
}

} // namespace

int main() {
    test_constant_time_equal_timing();
    test_mlkem_decapsulate_implicit_rejection_timing();
    return lzrc::test::summary("test_timing");
}
