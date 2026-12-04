#include "lzrc/keystore.hpp"

#include <algorithm>
#include <cstring>

#include "format.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view keystore_magic = "LZRCKEY1";
constexpr uint8_t keystore_version = 1;
constexpr size_t keystore_fixed_header_bytes = 8 + 1 + 1 + 2 + 4 + 32 + 12 + 8 + 32 + 2; // 102
constexpr size_t keystore_max_label_bytes = 256;

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

bool valid_key_kind(uint8_t k) noexcept {
    return k <= static_cast<uint8_t>(KeyKind::hybrid_secret_key);
}

void put_be16(byte* out, uint16_t v) noexcept {
    out[0] = static_cast<byte>((v >> 8) & 0xFFU);
    out[1] = static_cast<byte>(v & 0xFFU);
}

uint16_t get_be16(const byte* in) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(in[0]) << 8) |
                                 static_cast<uint16_t>(in[1]));
}

} // namespace

Result<SecureVector> pbkdf2_hmac_sha256(span<const byte> password,
                                        span<const byte> salt,
                                        uint32_t iterations,
                                        size_t output_length) {
    if (iterations == 0 || output_length == 0 || output_length > 1024U * 1024U) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "invalid PBKDF2 iterations or output length"));
    }

    const size_t blocks = (output_length + 31U) / 32U;
    SecureVector out(output_length);
    SecureVector salt_block(salt.size() + 4U);
    if (!salt.empty()) {
        memcpy(salt_block.data(), salt.data(), salt.size());
    }

    size_t written = 0;
    for (size_t block = 1; block <= blocks; ++block) {
        detail::put_u32(salt_block.data() + salt.size(), static_cast<uint32_t>(block));

        Digest256 u = hmac_sha256(password, salt_block.as_span());
        Digest256 acc = u;

        for (uint32_t iter = 1; iter < iterations; ++iter) {
            u = hmac_sha256(password, span<const byte>(u));
            for (size_t j = 0; j < 32U; ++j) {
                acc[j] ^= u[j];
            }
        }

        const size_t take = min<size_t>(32U, output_length - written);
        memcpy(out.data() + written, acc.data(), take);
        written += take;
        secure_zero(u.data(), u.size());
        secure_zero(acc.data(), acc.size());
    }

    return out;
}

Result<SecureVector> seal_keystore(span<const byte> secret_material,
                                   string_view passphrase,
                                   const KeystoreParams& params) {
    if (secret_material.empty() || secret_material.size() > keystore_max_secret_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "keystore secret must be between 1 byte and 1 MiB"));
    }
    if (passphrase.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "keystore passphrase must not be empty"));
    }
    if (params.iterations < keystore_min_iterations || params.iterations > keystore_max_iterations) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "keystore iterations out of allowed range [10000, 5000000]"));
    }
    if (params.label.size() > keystore_max_label_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "keystore label exceeds 256 bytes"));
    }
    if (!valid_key_kind(static_cast<uint8_t>(params.kind))) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid keystore key kind"));
    }

    auto salt = random_bytes(32);
    if (!salt) return unexpected(salt.error());
    auto nonce = random_bytes(12);
    if (!nonce) return unexpected(nonce.error());

    auto key = pbkdf2_hmac_sha256(as_bytes(passphrase), salt->as_span(), params.iterations, 32);
    if (!key) return unexpected(key.error());

    const uint32_t ct_len = static_cast<uint32_t>(secret_material.size() + 16U);
    const size_t header_bytes = keystore_fixed_header_bytes + params.label.size() + 4U;

    SecureVector header(header_bytes);
    size_t pos = 0;
    detail::put_magic(header.data() + pos, keystore_magic);
    pos += 8;
    header.data()[pos++] = byte{keystore_version};
    header.data()[pos++] = byte{static_cast<uint8_t>(params.kind)};
    header.data()[pos++] = byte{0};
    header.data()[pos++] = byte{0};
    detail::put_u32(header.data() + pos, params.iterations);
    pos += 4;
    memcpy(header.data() + pos, salt->data(), 32);
    pos += 32;
    memcpy(header.data() + pos, nonce->data(), 12);
    pos += 12;
    detail::put_u64(header.data() + pos, params.created_at);
    pos += 8;
    memcpy(header.data() + pos, params.fingerprint.data(), 32);
    pos += 32;
    put_be16(header.data() + pos, static_cast<uint16_t>(params.label.size()));
    pos += 2;
    if (!params.label.empty()) {
        memcpy(header.data() + pos, params.label.data(), params.label.size());
        pos += params.label.size();
    }
    detail::put_u32(header.data() + pos, ct_len);

    auto sealed = aead_seal(key->as_span(), nonce->as_span(), header.as_span(), secret_material);
    if (!sealed) return unexpected(sealed.error());

    SecureVector out(header.size() + sealed->size());
    memcpy(out.data(), header.data(), header.size());
    memcpy(out.data() + header.size(), sealed->data(), sealed->size());
    return out;
}

Result<KeystoreMetadata> inspect_keystore(span<const byte> blob) {
    if (blob.size() < keystore_fixed_header_bytes + 4U || !detail::has_magic(blob, keystore_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid keystore header"));
    }
    if (blob[8] != byte{keystore_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported keystore version"));
    }
    const uint8_t kind_raw = static_cast<uint8_t>(blob[9]);
    if (!valid_key_kind(kind_raw) || blob[10] != byte{0} || blob[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid keystore kind or flags"));
    }
    const uint32_t iterations = detail::get_u32(blob.data() + 12);
    if (iterations < keystore_min_iterations || iterations > keystore_max_iterations) {
        return unexpected(Error(ErrorCode::malformed_envelope, "keystore iterations out of bounds"));
    }
    const uint64_t created_at = detail::get_u64(blob.data() + 60);
    Digest256 fp{};
    memcpy(fp.data(), blob.data() + 68, 32);
    const uint16_t label_len = get_be16(blob.data() + 100);
    if (label_len > keystore_max_label_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "keystore label too large"));
    }
    const size_t header_bytes = keystore_fixed_header_bytes + label_len + 4U;
    if (blob.size() < header_bytes + 16U) {
        return unexpected(Error(ErrorCode::malformed_envelope, "truncated keystore blob"));
    }
    const uint32_t ct_len = detail::get_u32(blob.data() + keystore_fixed_header_bytes + label_len);
    if (ct_len < 16U || ct_len > keystore_max_secret_bytes + 16U ||
        blob.size() != header_bytes + static_cast<size_t>(ct_len)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "keystore ciphertext length mismatch"));
    }

    KeystoreMetadata meta;
    meta.kind = static_cast<KeyKind>(kind_raw);
    meta.iterations = iterations;
    meta.created_at = created_at;
    meta.fingerprint = fp;
    meta.label.assign(reinterpret_cast<const char*>(blob.data() + keystore_fixed_header_bytes), label_len);
    return meta;
}

Result<KeystoreEntry> open_keystore(span<const byte> blob, string_view passphrase) {
    if (passphrase.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "keystore passphrase must not be empty"));
    }
    auto meta = inspect_keystore(blob);
    if (!meta) return unexpected(meta.error());

    const span<const byte> salt = blob.subspan(16, 32);
    const span<const byte> nonce = blob.subspan(48, 12);
    const size_t header_bytes = keystore_fixed_header_bytes + meta->label.size() + 4U;
    const span<const byte> header = blob.first(header_bytes);
    const span<const byte> sealed = blob.subspan(header_bytes);

    auto key = pbkdf2_hmac_sha256(as_bytes(passphrase), salt, meta->iterations, 32);
    if (!key) return unexpected(key.error());

    auto opened = aead_open(key->as_span(), nonce, header, sealed);
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "keystore decryption failed (wrong passphrase or tampered blob)"));
    }

    KeystoreEntry entry;
    entry.metadata = move(*meta);
    entry.secret = move(*opened);
    return entry;
}

} // namespace lzrc
