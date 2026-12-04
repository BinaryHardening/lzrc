#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

// One share of a K-of-N Shamir threshold split over GF(256), with a SHA-256
// commitment to the original secret so corrupted or mismatched shares are
// detected immediately upon reconstruction.
struct ThresholdShare {
    uint8_t index{0};        // 1..255 (never 0)
    uint8_t threshold{0};    // K
    uint8_t total{0};        // N
    Digest256 commitment{};  // SHA-256(secret)
    SecureVector data{};
};

// Splits any secret (such as a blockchain validator seed, root key, or full
// 3,168-byte ML-KEM-1024 decapsulation key) into N shares using constant-time
// GF(256) Shamir secret sharing. Any K shares recover the exact secret; K - 1
// shares reveal zero information.
[[nodiscard]] Result<vector<ThresholdShare>> split_secret(span<const byte> secret,
                                                          uint8_t threshold,
                                                          uint8_t total_shares);

// Recovers the original secret from at least K valid shares and verifies the
// SHA-256 commitment in constant time.
[[nodiscard]] Result<SecureVector> recover_secret(span<const ThresholdShare> shares);

// Serializes a share into a compact binary blob (for storage or sealing).
[[nodiscard]] SecureVector encode_share(const ThresholdShare& share);
[[nodiscard]] Result<ThresholdShare> decode_share(span<const byte> encoded);

// Splits a secret into N = guardian_public_keys.size() shares and seals each
// share individually to its guardian's ML-KEM-1024 public key.
[[nodiscard]] Result<vector<SecureVector>> seal_threshold_shares(
    span<const byte> secret,
    uint8_t threshold,
    span<const span<const byte>> guardian_public_keys,
    string_view label = {});

// Opens a single guardian's PQ-sealed threshold share.
[[nodiscard]] Result<ThresholdShare> open_threshold_share(
    span<const byte> guardian_secret_key,
    span<const byte> sealed_share,
    string_view label = {});

} // namespace lzrc
