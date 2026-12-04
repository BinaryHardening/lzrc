#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "lzrc/error.hpp"

namespace lzrc {

using namespace std;

struct SelfTestItem {
    string name{};
    bool passed{false};
    uint64_t duration_us{0};
    string detail{};
};

struct HealthReport {
    bool all_passed{false};
    uint64_t total_duration_us{0};
    vector<SelfTestItem> checks{};
};

// Runs NIST SP 800-90B-style Repetition Count Test (RCT) and Adaptive
// Proportion / distribution health checks against the OS CSPRNG.
[[nodiscard]] Result<void> rng_health_check(size_t sample_bytes = 512);

// Runs a FIPS-style Power-On Self-Test (POST) covering SHA-256, HKDF-SHA-256,
// PBKDF2-HMAC-SHA-256, ChaCha20-Poly1305, X25519 (including low-order point
// rejection), ML-KEM-1024 (including implicit rejection), constant-time
// equality, and OS CSPRNG health.
[[nodiscard]] HealthReport run_self_test();

} // namespace lzrc
