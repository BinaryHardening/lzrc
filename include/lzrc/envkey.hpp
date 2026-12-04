#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t envkey_max_claims = 64;

// Rules-of-Engagement / environmental scope claims used to derive the
// decryption key. Claim values are never stored in the sealed blob; they are
// hashed canonically and mixed into HKDF-SHA-256 alongside the ML-KEM-1024
// shared secret.
struct EnvScope {
    string engagement_id{};
    uint64_t not_before{0};
    uint64_t expires_at{0}; // 0 disables expiration
    vector<pair<string, string>> claims{};
};

struct EnvMetadata {
    string engagement_id{};
    uint64_t not_before{0};
    uint64_t expires_at{0};
};

// Seals plaintext bound to a recipient ML-KEM-1024 public key, an engagement
// time window, and secret environmental claims (e.g. target domain, host, OS).
[[nodiscard]] Result<SecureVector> env_seal(span<const byte> recipient_public_key,
                                            span<const byte> plaintext,
                                            const EnvScope& scope,
                                            span<const byte> associated_data = {});

// Opens an environmentally keyed envelope only if the recipient secret key,
// engagement_id, every environmental claim, and current_time all match the
// sealed scope.
[[nodiscard]] Result<SecureVector> env_open(span<const byte> recipient_secret_key,
                                            span<const byte> env_blob,
                                            const EnvScope& expected_scope,
                                            uint64_t current_time,
                                            span<const byte> associated_data = {});

// Reads unencrypted scope metadata (engagement_id, not_before, expires_at)
// without revealing any environmental claim values.
[[nodiscard]] Result<EnvMetadata> env_inspect(span<const byte> env_blob);

} // namespace lzrc
