#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr uint32_t group_max_recipients = 1024;

// Encrypts plaintext ONCE under a random 256-bit Content Encryption Key (CEK)
// using ChaCha20-Poly1305 and wraps the CEK independently for every recipient's
// ML-KEM-1024 public key. Any single recipient can open the container in O(1)
// without needing other recipients' keys.
[[nodiscard]] Result<SecureVector> group_seal(
    span<const span<const byte>> recipient_public_keys,
    span<const byte> plaintext,
    span<const byte> associated_data = {});

// Opens a multi-recipient container using one authorized recipient's key pair.
[[nodiscard]] Result<SecureVector> group_open(
    span<const byte> recipient_public_key,
    span<const byte> recipient_secret_key,
    span<const byte> group_blob,
    span<const byte> associated_data = {});

// Returns the SHA-256 public-key fingerprints of all recipients in a group container
// without requiring any secret key.
[[nodiscard]] Result<vector<Digest256>> group_list_recipients(span<const byte> group_blob);

} // namespace lzrc
