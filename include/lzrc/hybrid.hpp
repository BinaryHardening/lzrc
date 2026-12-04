#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t x25519_key_bytes = 32;
inline constexpr size_t hybrid_public_key_bytes = mlkem1024_public_key_bytes + x25519_key_bytes;   // 1600
inline constexpr size_t hybrid_secret_key_bytes = mlkem1024_secret_key_bytes + x25519_key_bytes;   // 3200
inline constexpr size_t hybrid_ciphertext_bytes = mlkem1024_ciphertext_bytes + x25519_key_bytes;   // 1600
inline constexpr size_t hybrid_shared_secret_bytes = 32;

using X25519PublicKey = array<byte, x25519_key_bytes>;
using X25519SecretKey = SecureArray<x25519_key_bytes>;
using HybridPublicKey = array<byte, hybrid_public_key_bytes>;
using HybridSecretKey = SecureArray<hybrid_secret_key_bytes>;
using HybridCiphertext = array<byte, hybrid_ciphertext_bytes>;
using HybridSharedSecret = SecureArray<hybrid_shared_secret_bytes>;

struct HybridKeyPair {
    HybridPublicKey public_key{};
    HybridSecretKey secret_key{};
};

struct HybridEncapsulation {
    HybridCiphertext ciphertext{};
    HybridSharedSecret shared_secret{};
};

// RFC 7748 constant-time X25519 scalar multiplication.
// Rejects all-zero shared secrets (low-order / contributory check).
[[nodiscard]] Result<SecureArray<x25519_key_bytes>> x25519(span<const byte> scalar,
                                                           span<const byte> u_coordinate);

[[nodiscard]] Result<X25519PublicKey> x25519_public_from_secret(span<const byte> secret_key);

// Hybrid X25519 + FIPS 203 ML-KEM-1024 KEM:
// Remains secure as long as EITHER ML-KEM-1024 OR X25519 holds.
[[nodiscard]] Result<HybridKeyPair> hybrid_generate();

[[nodiscard]] Result<HybridEncapsulation> hybrid_encapsulate(span<const byte> recipient_public_key);

[[nodiscard]] Result<HybridSharedSecret> hybrid_decapsulate(span<const byte> ciphertext,
                                                            span<const byte> recipient_secret_key);

// Hybrid authenticated envelope encryption (X25519 + ML-KEM-1024 + HKDF-SHA-256 + ChaCha20-Poly1305).
[[nodiscard]] Result<SecureVector> hybrid_seal_envelope(span<const byte> recipient_public_key,
                                                        span<const byte> plaintext,
                                                        span<const byte> associated_data = {});

[[nodiscard]] Result<SecureVector> hybrid_open_envelope(span<const byte> recipient_secret_key,
                                                        span<const byte> envelope,
                                                        span<const byte> associated_data = {});

} // namespace lzrc
