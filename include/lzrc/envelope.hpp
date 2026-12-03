#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t envelope_header_bytes = 36;
inline constexpr size_t envelope_nonce_bytes = 12;
inline constexpr uint8_t envelope_version = 1;
inline constexpr uint8_t envelope_suite = 1;

// Encrypts one message to an ML-KEM-1024 recipient. The returned envelope
// contains the KEM ciphertext, a random nonce, and an authenticated ciphertext.
// The associated data is authenticated but not included in the envelope.
[[nodiscard]] Result<SecureVector> seal_envelope(span<const byte> recipient_public_key,
                                                  span<const byte> plaintext,
                                                  span<const byte> associated_data = {});

[[nodiscard]] Result<SecureVector> open_envelope(span<const byte> recipient_secret_key,
                                                  span<const byte> envelope,
                                                  span<const byte> associated_data = {});

[[nodiscard]] Result<SecureVector> seal_text(span<const byte> recipient_public_key,
                                             string_view text,
                                             string_view associated_data = {});

[[nodiscard]] Result<SecureVector> open_text(span<const byte> recipient_secret_key,
                                             span<const byte> envelope,
                                             string_view associated_data = {});

} // namespace lzrc
