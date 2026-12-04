#include "lzrc/shellcode.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <set>

#include "format.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view shellcode_magic = "LZRCSHC1";
constexpr string_view shellcode_kdf_info = "LZRC-MLKEM/v1/shellcode";
constexpr uint8_t shellcode_version = 1;
constexpr uint8_t shellcode_suite = 1;

constexpr size_t header_not_before_offset = 12;
constexpr size_t header_expires_at_offset = 20;
constexpr size_t header_shellcode_length_offset = 28;
constexpr size_t header_engagement_length_offset = 36;
constexpr size_t header_reserved_offset = 38;
constexpr size_t header_kem_ciphertext_offset = 40;
constexpr size_t header_nonce_offset = header_kem_ciphertext_offset + mlkem1024_ciphertext_bytes;
constexpr size_t header_fixed_bytes = header_nonce_offset + 12;

constexpr size_t replay_cache_limit = 4096;

mutex replay_mutex;
set<Digest256> replay_cache;

struct ParsedShellcode {
    ShellcodeMetadata metadata{};
    size_t header_bytes{0};
    span<const byte> header{};
    span<const byte> kem_ciphertext{};
    span<const byte> nonce{};
};

void put_be16(byte* output, uint16_t value) noexcept {
    output[0] = static_cast<byte>((value >> 8) & 0xFFU);
    output[1] = static_cast<byte>(value & 0xFFU);
}

uint16_t get_be16(const byte* input) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(input[0]) << 8) |
                                 static_cast<uint16_t>(input[1]));
}

Result<void> validate_policy(const ShellcodePolicy& policy) {
    if ((policy.flags & ~shellcode_supported_flags) != 0) {
        return unexpected(Error(ErrorCode::invalid_argument, "unsupported shellcode policy flags"));
    }
    if ((policy.flags & shellcode_flag_env_bound) != 0) {
        if (policy.engagement_id.empty() || policy.engagement_id.size() > shellcode_max_engagement_id) {
            return unexpected(Error(ErrorCode::invalid_argument,
                                    "environment-bound shellcode requires an engagement_id"));
        }
        if (policy.claims.empty()) {
            return unexpected(Error(ErrorCode::invalid_argument,
                                    "environment-bound shellcode requires at least one claim"));
        }
    } else if (!policy.engagement_id.empty() || !policy.claims.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "engagement_id and claims require the env_bound flag"));
    }
    if (policy.expires_at != 0 && policy.not_before >= policy.expires_at) {
        return unexpected(Error(ErrorCode::invalid_argument, "not_before must precede expires_at"));
    }
    return {};
}

Result<Digest256> hash_claims(const vector<pair<string, string>>& claims) {
    if (claims.size() > shellcode_max_claims) {
        return unexpected(Error(ErrorCode::invalid_argument, "too many shellcode claims"));
    }

    vector<pair<string, string>> sorted = claims;
    sort(sorted.begin(), sorted.end(), [](const auto& left, const auto& right) {
        return left.first < right.first;
    });
    for (size_t index = 0; index < sorted.size(); ++index) {
        if (sorted[index].first.empty() ||
            sorted[index].first.size() > shellcode_max_claim_key ||
            sorted[index].second.size() > shellcode_max_claim_value) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid shellcode claim key or value"));
        }
        if (index > 0 && sorted[index].first == sorted[index - 1].first) {
            return unexpected(Error(ErrorCode::invalid_argument, "duplicate shellcode claim key"));
        }
    }

    constexpr string_view domain = "LZRC-SHELLCODE/v1/claims";
    size_t total = domain.size();
    for (const auto& [key, value] : sorted) {
        total += 4U + key.size() + 4U + value.size();
    }

    SecureVector buffer(total);
    size_t offset = 0;
    memcpy(buffer.data(), domain.data(), domain.size());
    offset += domain.size();
    for (const auto& [key, value] : sorted) {
        detail::put_u32(buffer.data() + offset, static_cast<uint32_t>(key.size()));
        offset += 4;
        memcpy(buffer.data() + offset, key.data(), key.size());
        offset += key.size();
        detail::put_u32(buffer.data() + offset, static_cast<uint32_t>(value.size()));
        offset += 4;
        if (!value.empty()) {
            memcpy(buffer.data() + offset, value.data(), value.size());
            offset += value.size();
        }
    }
    return sha256(buffer.as_span());
}

SecureVector build_shellcode_header(const ShellcodePolicy& policy,
                                    span<const byte> kem_ciphertext,
                                    span<const byte> nonce,
                                    uint64_t shellcode_length) {
    SecureVector header(header_fixed_bytes + policy.engagement_id.size());
    detail::put_magic(header.data(), shellcode_magic);
    header.data()[8] = byte{shellcode_version};
    header.data()[9] = byte{shellcode_suite};
    header.data()[10] = static_cast<byte>(policy.flags);
    header.data()[11] = byte{0};
    detail::put_u64(header.data() + header_not_before_offset, policy.not_before);
    detail::put_u64(header.data() + header_expires_at_offset, policy.expires_at);
    detail::put_u64(header.data() + header_shellcode_length_offset, shellcode_length);
    put_be16(header.data() + header_engagement_length_offset,
             static_cast<uint16_t>(policy.engagement_id.size()));
    put_be16(header.data() + header_reserved_offset, 0);
    memcpy(header.data() + header_kem_ciphertext_offset,
           kem_ciphertext.data(),
           kem_ciphertext.size());
    memcpy(header.data() + header_nonce_offset, nonce.data(), nonce.size());
    memcpy(header.data() + header_fixed_bytes,
           policy.engagement_id.data(),
           policy.engagement_id.size());
    return header;
}

Result<ParsedShellcode> parse_shellcode(span<const byte> sealed) {
    if (sealed.size() < header_fixed_bytes + 16U) {
        return unexpected(Error(ErrorCode::malformed_envelope, "shellcode blob is too short"));
    }
    if (!detail::has_magic(sealed, shellcode_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "shellcode magic does not match"));
    }
    if (sealed[8] != byte{shellcode_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported shellcode version"));
    }
    if (sealed[9] != byte{shellcode_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported shellcode suite"));
    }
    const uint32_t flags = static_cast<uint32_t>(sealed[10]);
    if ((flags & ~shellcode_supported_flags) != 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unsupported shellcode flags"));
    }
    if (sealed[11] != byte{0} ||
        get_be16(sealed.data() + header_reserved_offset) != 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "shellcode reserved fields are not zero"));
    }

    const uint16_t engagement_length = get_be16(sealed.data() + header_engagement_length_offset);
    if (engagement_length > shellcode_max_engagement_id ||
        ((flags & shellcode_flag_env_bound) != 0 && engagement_length == 0)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid shellcode engagement_id length"));
    }

    const uint64_t shellcode_length = detail::get_u64(sealed.data() + header_shellcode_length_offset);
    if (shellcode_length == 0 || shellcode_length > shellcode_max_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "shellcode length is outside the allowed range"));
    }

    const size_t header_bytes = header_fixed_bytes + engagement_length;
    if (sealed.size() < header_bytes + 16U ||
        sealed.size() - header_bytes != shellcode_length + 16U) {
        return unexpected(Error(ErrorCode::malformed_envelope, "shellcode ciphertext length mismatch"));
    }

    ParsedShellcode parsed;
    parsed.metadata.flags = flags;
    parsed.metadata.engagement_id.assign(
        reinterpret_cast<const char*>(sealed.data() + header_fixed_bytes),
        engagement_length);
    parsed.metadata.not_before = detail::get_u64(sealed.data() + header_not_before_offset);
    parsed.metadata.expires_at = detail::get_u64(sealed.data() + header_expires_at_offset);
    parsed.metadata.shellcode_bytes = shellcode_length;
    parsed.header_bytes = header_bytes;
    parsed.header = sealed.first(header_bytes);
    parsed.kem_ciphertext = sealed.subspan(header_kem_ciphertext_offset, mlkem1024_ciphertext_bytes);
    parsed.nonce = sealed.subspan(header_nonce_offset, 12);
    return parsed;
}

SecureVector derive_shellcode_key(span<const byte> shared_secret,
                                  const Digest256& claims_hash,
                                  span<const byte> kem_ciphertext,
                                  const ShellcodePolicy& policy) {
    SecureVector input_key_material(shared_secret.size() + claims_hash.size() +
                                    4U + 8U + 8U + 2U + policy.engagement_id.size());
    size_t offset = 0;
    memcpy(input_key_material.data(), shared_secret.data(), shared_secret.size());
    offset += shared_secret.size();
    memcpy(input_key_material.data() + offset, claims_hash.data(), claims_hash.size());
    offset += claims_hash.size();
    detail::put_u32(input_key_material.data() + offset, policy.flags);
    offset += 4;
    detail::put_u64(input_key_material.data() + offset, policy.not_before);
    offset += 8;
    detail::put_u64(input_key_material.data() + offset, policy.expires_at);
    offset += 8;
    put_be16(input_key_material.data() + offset,
             static_cast<uint16_t>(policy.engagement_id.size()));
    offset += 2;
    memcpy(input_key_material.data() + offset,
           policy.engagement_id.data(),
           policy.engagement_id.size());

    const Digest256 salt = sha256(kem_ciphertext);
    return hkdf_sha256(input_key_material.as_span(),
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(shellcode_kdf_info.data()),
                                        shellcode_kdf_info.size()),
                       32);
}

SecureVector build_aad(span<const byte> header, span<const byte> associated_data) {
    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }
    return aad;
}

Result<void> consume_single_use(span<const byte> sealed) {
    const Digest256 digest = sha256(sealed);
    lock_guard<mutex> lock(replay_mutex);
    if (replay_cache.contains(digest)) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "single-use shellcode has already been opened in this process"));
    }
    if (replay_cache.size() >= replay_cache_limit) {
        return unexpected(Error(ErrorCode::internal_error, "single-use shellcode registry is full"));
    }
    replay_cache.insert(digest);
    return {};
}

} // namespace

Result<SecureVector> seal_shellcode(span<const byte> recipient_public_key,
                                    span<const byte> shellcode,
                                    const ShellcodePolicy& policy,
                                    span<const byte> associated_data) {
    if (recipient_public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient public key must be an ML-KEM-1024 key"));
    }
    if (shellcode.empty() || shellcode.size() > shellcode_max_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "shellcode length must be between 1 byte and 64 MiB"));
    }
    auto policy_status = validate_policy(policy);
    if (!policy_status) {
        return unexpected(policy_status.error());
    }
    auto claims_hash = hash_claims(policy.claims);
    if (!claims_hash) {
        return unexpected(claims_hash.error());
    }

    auto encapsulation = mlkem1024_encapsulate(recipient_public_key);
    if (!encapsulation) {
        return unexpected(encapsulation.error());
    }
    auto nonce = random_bytes(12);
    if (!nonce) {
        return unexpected(nonce.error());
    }

    const span<const byte> kem_ciphertext(encapsulation->ciphertext.data(),
                                          encapsulation->ciphertext.size());
    SecureVector key = derive_shellcode_key(encapsulation->shared_secret.as_span(),
                                            *claims_hash,
                                            kem_ciphertext,
                                            policy);
    SecureVector header = build_shellcode_header(policy,
                                                 kem_ciphertext,
                                                 nonce->as_span(),
                                                 shellcode.size());
    SecureVector aad = build_aad(header.as_span(), associated_data);
    auto sealed = aead_seal(key.as_span(), nonce->as_span(), aad.as_span(), shellcode);
    if (!sealed) {
        return unexpected(sealed.error());
    }

    SecureVector output(header.size() + sealed->size());
    memcpy(output.data(), header.data(), header.size());
    memcpy(output.data() + header.size(), sealed->data(), sealed->size());
    return output;
}

Result<SecureVector> open_shellcode(span<const byte> recipient_secret_key,
                                    span<const byte> sealed_shellcode,
                                    const ShellcodePolicy& expected,
                                    uint64_t current_time,
                                    span<const byte> associated_data) {
    auto policy_status = validate_policy(expected);
    if (!policy_status) {
        return unexpected(policy_status.error());
    }
    auto parsed = parse_shellcode(sealed_shellcode);
    if (!parsed) {
        return unexpected(parsed.error());
    }
    const ShellcodeMetadata& metadata = parsed->metadata;

    if (metadata.flags != expected.flags ||
        metadata.engagement_id != expected.engagement_id ||
        (expected.not_before != 0 && metadata.not_before != expected.not_before) ||
        (expected.expires_at != 0 && metadata.expires_at != expected.expires_at)) {
        return unexpected(Error(ErrorCode::authentication_failed, "shellcode policy mismatch"));
    }
    if (current_time < metadata.not_before) {
        return unexpected(Error(ErrorCode::authentication_failed, "shellcode is not yet valid"));
    }
    if (metadata.expires_at != 0 && current_time > metadata.expires_at) {
        return unexpected(Error(ErrorCode::authentication_failed, "shellcode has expired"));
    }

    auto claims_hash = hash_claims(expected.claims);
    if (!claims_hash) {
        return unexpected(claims_hash.error());
    }
    auto shared_secret = mlkem1024_decapsulate(parsed->kem_ciphertext, recipient_secret_key);
    if (!shared_secret) {
        return unexpected(shared_secret.error());
    }

    // The authenticated header carries the sealing-time binding values. Key
    // derivation must use those values rather than the caller's optional
    // expected-time fields, otherwise an open call that leaves not_before or
    // expires_at unconstrained would derive a different key than sealing did.
    ShellcodePolicy binding = expected;
    binding.flags = metadata.flags;
    binding.engagement_id = metadata.engagement_id;
    binding.not_before = metadata.not_before;
    binding.expires_at = metadata.expires_at;

    SecureVector key = derive_shellcode_key(shared_secret->as_span(),
                                            *claims_hash,
                                            parsed->kem_ciphertext,
                                            binding);
    SecureVector aad = build_aad(parsed->header, associated_data);
    auto opened = aead_open(key.as_span(), parsed->nonce, aad.as_span(), sealed_shellcode.subspan(parsed->header_bytes));
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "shellcode authentication failed (wrong key, claims, AAD, or tampered blob)"));
    }
    if ((metadata.flags & shellcode_flag_single_use) != 0) {
        auto consumed = consume_single_use(sealed_shellcode);
        if (!consumed) {
            return unexpected(consumed.error());
        }
    }
    return opened;
}

Result<GuardedBuffer> open_shellcode_image(span<const byte> recipient_secret_key,
                                           span<const byte> sealed_shellcode,
                                           const ShellcodePolicy& expected,
                                           uint64_t current_time,
                                           span<const byte> associated_data) {
    auto opened = open_shellcode(recipient_secret_key,
                                 sealed_shellcode,
                                 expected,
                                 current_time,
                                 associated_data);
    if (!opened) {
        return unexpected(opened.error());
    }

    auto image = GuardedBuffer::allocate(opened->size());
    if (!image) {
        return unexpected(image.error());
    }
    memcpy(image->data(), opened->data(), opened->size());
    opened->clear();

    auto executable = image->protect_executable();
    if (!executable) {
        return unexpected(executable.error());
    }
    return move(*image);
}

Result<ShellcodeMetadata> shellcode_inspect(span<const byte> sealed_shellcode) {
    auto parsed = parse_shellcode(sealed_shellcode);
    if (!parsed) {
        return unexpected(parsed.error());
    }
    return parsed->metadata;
}

} // namespace lzrc
