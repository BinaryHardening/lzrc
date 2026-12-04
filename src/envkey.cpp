#include "lzrc/envkey.hpp"

#include <algorithm>
#include <cstring>

#include "format.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view env_magic = "LZRCENV1";
constexpr uint8_t env_version = 1;
constexpr size_t env_max_engagement_id = 128;
constexpr size_t env_fixed_prefix_bytes = 8 + 1 + 3 + 8 + 8 + 2; // 30

void put_be16(byte* out, uint16_t v) noexcept {
    out[0] = static_cast<byte>((v >> 8) & 0xFFU);
    out[1] = static_cast<byte>(v & 0xFFU);
}

uint16_t get_be16(const byte* in) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(in[0]) << 8) |
                                 static_cast<uint16_t>(in[1]));
}

Result<Digest256> hash_claims(const vector<pair<string, string>>& claims) {
    if (claims.size() > envkey_max_claims) {
        return unexpected(Error(ErrorCode::invalid_argument, "too many environmental claims (max 64)"));
    }
    vector<pair<string, string>> sorted = claims;
    sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    for (size_t i = 0; i < sorted.size(); ++i) {
        if (sorted[i].first.empty() || sorted[i].first.size() > 128U || sorted[i].second.size() > 512U) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid environmental claim key or value"));
        }
        if (i > 0 && sorted[i].first == sorted[i - 1].first) {
            return unexpected(Error(ErrorCode::invalid_argument, "duplicate environmental claim key"));
        }
    }

    const string_view domain = "LZRC-ENV/v1/claims";
    size_t total = domain.size();
    for (const auto& [k, v] : sorted) {
        total += 4U + k.size() + 4U + v.size();
    }

    SecureVector buf(total);
    size_t pos = 0;
    memcpy(buf.data() + pos, domain.data(), domain.size());
    pos += domain.size();
    for (const auto& [k, v] : sorted) {
        detail::put_u32(buf.data() + pos, static_cast<uint32_t>(k.size()));
        pos += 4;
        memcpy(buf.data() + pos, k.data(), k.size());
        pos += k.size();
        detail::put_u32(buf.data() + pos, static_cast<uint32_t>(v.size()));
        pos += 4;
        if (!v.empty()) {
            memcpy(buf.data() + pos, v.data(), v.size());
            pos += v.size();
        }
    }
    return sha256(buf.as_span());
}

SecureVector derive_env_key(span<const byte> kem_ss,
                            const Digest256& claims_hash,
                            span<const byte> kem_ct,
                            string_view engagement_id) {
    SecureVector ikm(kem_ss.size() + claims_hash.size());
    memcpy(ikm.data(), kem_ss.data(), kem_ss.size());
    memcpy(ikm.data() + kem_ss.size(), claims_hash.data(), claims_hash.size());

    const Digest256 salt = sha256(kem_ct);
    string info = "LZRC-ENV/v1/aead-key|";
    info += engagement_id;

    return hkdf_sha256(ikm.as_span(),
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(info.data()), info.size()),
                       32);
}

} // namespace

Result<SecureVector> env_seal(span<const byte> recipient_public_key,
                              span<const byte> plaintext,
                              const EnvScope& scope,
                              span<const byte> associated_data) {
    if (scope.engagement_id.empty() || scope.engagement_id.size() > env_max_engagement_id) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid engagement_id"));
    }
    if (scope.expires_at != 0 && scope.not_before > scope.expires_at) {
        return unexpected(Error(ErrorCode::invalid_argument, "not_before exceeds expires_at"));
    }

    auto claims_hash = hash_claims(scope.claims);
    if (!claims_hash) return unexpected(claims_hash.error());

    auto enc = mlkem1024_encapsulate(recipient_public_key);
    if (!enc) return unexpected(enc.error());

    auto nonce = random_bytes(12);
    if (!nonce) return unexpected(nonce.error());

    SecureVector key = derive_env_key(enc->shared_secret.as_span(),
                                      *claims_hash,
                                      span<const byte>(enc->ciphertext),
                                      scope.engagement_id);

    const uint64_t ct_len = static_cast<uint64_t>(plaintext.size() + 16U);
    const size_t header_bytes = env_fixed_prefix_bytes + scope.engagement_id.size() +
                                mlkem1024_ciphertext_bytes + 12U + 8U;

    SecureVector header(header_bytes);
    size_t pos = 0;
    detail::put_magic(header.data() + pos, env_magic);
    pos += 8;
    header.data()[pos++] = byte{env_version};
    header.data()[pos++] = byte{0};
    header.data()[pos++] = byte{0};
    header.data()[pos++] = byte{0};
    detail::put_u64(header.data() + pos, scope.not_before);
    pos += 8;
    detail::put_u64(header.data() + pos, scope.expires_at);
    pos += 8;
    put_be16(header.data() + pos, static_cast<uint16_t>(scope.engagement_id.size()));
    pos += 2;
    memcpy(header.data() + pos, scope.engagement_id.data(), scope.engagement_id.size());
    pos += scope.engagement_id.size();
    memcpy(header.data() + pos, enc->ciphertext.data(), mlkem1024_ciphertext_bytes);
    pos += mlkem1024_ciphertext_bytes;
    memcpy(header.data() + pos, nonce->data(), 12);
    pos += 12;
    detail::put_u64(header.data() + pos, ct_len);

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    auto sealed = aead_seal(key.as_span(), nonce->as_span(), aad.as_span(), plaintext);
    if (!sealed) return unexpected(sealed.error());

    SecureVector out(header.size() + sealed->size());
    memcpy(out.data(), header.data(), header.size());
    memcpy(out.data() + header.size(), sealed->data(), sealed->size());
    return out;
}

Result<EnvMetadata> env_inspect(span<const byte> env_blob) {
    if (env_blob.size() < env_fixed_prefix_bytes || !detail::has_magic(env_blob, env_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid envkey header"));
    }
    if (env_blob[8] != byte{env_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported envkey version"));
    }
    if (env_blob[9] != byte{0} || env_blob[10] != byte{0} || env_blob[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unsupported envkey flags"));
    }

    const uint64_t not_before = detail::get_u64(env_blob.data() + 12);
    const uint64_t expires_at = detail::get_u64(env_blob.data() + 20);
    const uint16_t id_len = get_be16(env_blob.data() + 28);
    if (id_len == 0 || id_len > env_max_engagement_id) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid envkey engagement_id length"));
    }

    const size_t header_bytes = env_fixed_prefix_bytes + id_len + mlkem1024_ciphertext_bytes + 12U + 8U;
    if (env_blob.size() < header_bytes + 16U) {
        return unexpected(Error(ErrorCode::malformed_envelope, "truncated envkey envelope"));
    }
    const uint64_t ct_len = detail::get_u64(env_blob.data() + header_bytes - 8U);
    if (ct_len < 16U || ct_len != static_cast<uint64_t>(env_blob.size() - header_bytes)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "envkey ciphertext length mismatch"));
    }

    EnvMetadata meta;
    meta.engagement_id.assign(reinterpret_cast<const char*>(env_blob.data() + env_fixed_prefix_bytes), id_len);
    meta.not_before = not_before;
    meta.expires_at = expires_at;
    return meta;
}

Result<SecureVector> env_open(span<const byte> recipient_secret_key,
                              span<const byte> env_blob,
                              const EnvScope& expected_scope,
                              uint64_t current_time,
                              span<const byte> associated_data) {
    auto meta = env_inspect(env_blob);
    if (!meta) return unexpected(meta.error());

    if (expected_scope.engagement_id != meta->engagement_id) {
        return unexpected(Error(ErrorCode::authentication_failed, "engagement_id scope mismatch"));
    }
    if (current_time < meta->not_before) {
        return unexpected(Error(ErrorCode::authentication_failed, "envkey envelope is not yet valid"));
    }
    if (meta->expires_at != 0 && current_time > meta->expires_at) {
        return unexpected(Error(ErrorCode::authentication_failed, "envkey envelope has expired"));
    }

    auto claims_hash = hash_claims(expected_scope.claims);
    if (!claims_hash) return unexpected(claims_hash.error());

    const size_t id_end = env_fixed_prefix_bytes + meta->engagement_id.size();
    const span<const byte> kem_ct = env_blob.subspan(id_end, mlkem1024_ciphertext_bytes);
    const span<const byte> nonce = env_blob.subspan(id_end + mlkem1024_ciphertext_bytes, 12);
    const size_t header_bytes = id_end + mlkem1024_ciphertext_bytes + 12U + 8U;
    const span<const byte> header = env_blob.first(header_bytes);
    const span<const byte> sealed = env_blob.subspan(header_bytes);

    auto ss = mlkem1024_decapsulate(kem_ct, recipient_secret_key);
    if (!ss) return unexpected(ss.error());

    SecureVector key = derive_env_key(ss->as_span(), *claims_hash, kem_ct, meta->engagement_id);

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    auto opened = aead_open(key.as_span(), nonce, aad.as_span(), sealed);
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "envkey decryption failed (wrong environment claims, key, or tampered blob)"));
    }
    return opened;
}

} // namespace lzrc
