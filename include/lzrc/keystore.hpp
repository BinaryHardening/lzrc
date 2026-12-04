#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr uint32_t keystore_default_iterations = 210000U;
inline constexpr uint32_t keystore_min_iterations = 10000U;
inline constexpr uint32_t keystore_max_iterations = 5000000U;
inline constexpr size_t keystore_max_secret_bytes = 1024U * 1024U;

enum class KeyKind : uint8_t {
    raw_secret = 0,
    mlkem1024_secret_key = 1,
    hybrid_secret_key = 2,
};

struct KeystoreParams {
    KeyKind kind{KeyKind::raw_secret};
    uint32_t iterations{keystore_default_iterations};
    uint64_t created_at{0};
    Digest256 fingerprint{};
    string label{};
};

struct KeystoreMetadata {
    KeyKind kind{KeyKind::raw_secret};
    uint32_t iterations{0};
    uint64_t created_at{0};
    Digest256 fingerprint{};
    string label{};
};

struct KeystoreEntry {
    KeystoreMetadata metadata{};
    SecureVector secret{};
};

// RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA-256.
[[nodiscard]] Result<SecureVector> pbkdf2_hmac_sha256(span<const byte> password,
                                                      span<const byte> salt,
                                                      uint32_t iterations,
                                                      size_t output_length);

// Encrypts secret key material at rest into an authenticated .lzkey blob using
// PBKDF2-HMAC-SHA-256 + ChaCha20-Poly1305 with all metadata bound into AAD.
[[nodiscard]] Result<SecureVector> seal_keystore(span<const byte> secret_material,
                                                 string_view passphrase,
                                                 const KeystoreParams& params = {});

// Unseals an authenticated .lzkey blob using the passphrase.
[[nodiscard]] Result<KeystoreEntry> open_keystore(span<const byte> blob,
                                                  string_view passphrase);

// Reads unencrypted metadata (kind, iterations, timestamp, fingerprint, label)
// from a .lzkey blob without requiring the passphrase.
[[nodiscard]] Result<KeystoreMetadata> inspect_keystore(span<const byte> blob);

} // namespace lzrc
