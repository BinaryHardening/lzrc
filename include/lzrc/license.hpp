#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

// A post-quantum, authenticated software license entitlement sealed with
// ML-KEM-1024 + HKDF-SHA-256 + ChaCha20-Poly1305. Unlike plaintext or base64
// JWT licenses, customer identifiers, feature flags, and metadata remain
// confidential at rest and are cryptographically bound to the product and
// optional device identifier.
struct License {
    string product_id{};
    string customer_id{};
    string device_id{};
    uint64_t issued_at{0};
    uint64_t not_before{0};
    uint64_t expires_at{0}; // 0 means perpetual
    uint64_t features{0};
    string metadata{};

    [[nodiscard]] bool has_feature(uint64_t mask) const noexcept {
        return (features & mask) == mask;
    }
};

// Seals a license entitlement for a recipient ML-KEM-1024 public key.
[[nodiscard]] Result<SecureVector> issue_license(span<const byte> recipient_public_key,
                                                 const License& license);

// Opens and validates a sealed license token.
// - Checks AEAD authenticity and product_id binding.
// - If device_id was bound at issuance, requires an exact match.
// - Enforces not_before <= now <= expires_at (when expires_at != 0).
//   Passing now_unix == 0 uses the current system Unix timestamp.
// - Enforces (license.features & required_features) == required_features.
[[nodiscard]] Result<License> verify_license(span<const byte> recipient_secret_key,
                                             span<const byte> token,
                                             string_view expected_product_id,
                                             string_view device_id = {},
                                             uint64_t now_unix = 0,
                                             uint64_t required_features = 0);

} // namespace lzrc
