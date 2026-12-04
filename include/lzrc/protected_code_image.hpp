#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "lzrc/error.hpp"
#include "lzrc/memguard.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr uint32_t protected_code_image_flag_single_use = 0x01;
inline constexpr uint32_t protected_code_image_flag_env_bound = 0x02;
inline constexpr uint32_t protected_code_image_supported_flags =
    protected_code_image_flag_single_use | protected_code_image_flag_env_bound;

inline constexpr size_t protected_code_image_max_bytes = 64ULL * 1024ULL * 1024ULL;
inline constexpr size_t protected_code_image_max_engagement_id = 128;
inline constexpr size_t protected_code_image_max_claims = 64;
inline constexpr size_t protected_code_image_max_claim_key = 128;
inline constexpr size_t protected_code_image_max_claim_value = 512;

// Decryption policy for an executable image. Environmental claims are never
// stored in the sealed blob. They are canonicalized into a SHA-256 digest and
// mixed into HKDF-SHA-256 with the ML-KEM-1024 shared secret, so a wrong host,
// engagement, or claim set fails authentication instead of exposing plaintext.
struct ProtectedCodeImagePolicy {
    uint32_t flags{0};
    string engagement_id{};
    uint64_t not_before{0};
    uint64_t expires_at{0}; // 0 disables expiration
    vector<pair<string, string>> claims{};
};

struct ProtectedCodeImageMetadata {
    uint32_t flags{0};
    string engagement_id{};
    uint64_t not_before{0};
    uint64_t expires_at{0};
    uint64_t protected_code_image_bytes{0};
};

// Seals an executable image under an ML-KEM-1024 recipient key and a policy.
// The policy metadata and caller AAD are authenticated as AEAD associated data.
[[nodiscard]] Result<SecureVector> seal_protected_code_image(
    span<const byte> recipient_public_key,
    span<const byte> protected_code_image,
    const ProtectedCodeImagePolicy& policy,
    span<const byte> associated_data = {});

// Opens a sealed executable image only when the expected flags, engagement,
// claims, key, AAD, and current time all satisfy the authenticated policy.
// When expected.not_before or expected.expires_at is non-zero, it must match the
// value in the sealed blob; zero leaves that field unconstrained.
[[nodiscard]] Result<SecureVector> open_protected_code_image(
    span<const byte> recipient_secret_key,
    span<const byte> sealed_protected_code_image,
    const ProtectedCodeImagePolicy& expected,
    uint64_t current_time,
    span<const byte> associated_data = {});

// Decrypts directly into a guard-paged buffer and changes the page protection
// to read/execute. The returned buffer remains locked and is wiped on release.
[[nodiscard]] Result<GuardedBuffer> open_protected_code_image_executable(
    span<const byte> recipient_secret_key,
    span<const byte> sealed_protected_code_image,
    const ProtectedCodeImagePolicy& expected,
    uint64_t current_time,
    span<const byte> associated_data = {});

// Reads the unencrypted policy metadata without decrypting the image.
[[nodiscard]] Result<ProtectedCodeImageMetadata> inspect_protected_code_image(
    span<const byte> sealed_protected_code_image);

} // namespace lzrc
