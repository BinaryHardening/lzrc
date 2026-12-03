#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

using Digest256 = array<byte, 32>;

[[nodiscard]] Digest256 sha256(span<const byte> input);
[[nodiscard]] Digest256 sha256(string_view input);
[[nodiscard]] Digest256 hmac_sha256(span<const byte> key, span<const byte> input);
[[nodiscard]] SecureVector hkdf_sha256(span<const byte> input_key_material,
                                      span<const byte> salt,
                                      span<const byte> info,
                                      size_t output_length);

[[nodiscard]] Result<void> random_fill(span<byte> output);
[[nodiscard]] Result<SecureVector> random_bytes(size_t length);

// ChaCha20-Poly1305 as specified by RFC 8439. The returned buffer is the
// ciphertext followed by the 16-byte authentication tag. open() returns no
// value when authentication fails.
[[nodiscard]] Result<SecureVector> aead_seal(span<const byte> key,
                                            span<const byte> nonce,
                                            span<const byte> associated_data,
                                            span<const byte> plaintext);

[[nodiscard]] Result<SecureVector> aead_open(span<const byte> key,
                                            span<const byte> nonce,
                                            span<const byte> associated_data,
                                            span<const byte> sealed_data);

} // namespace lzrc
