#include "lzrc/group.hpp"

#include <cstring>
#include <set>

#include "format.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view group_magic = "LZRCGRP1";
constexpr uint8_t group_version = 1;
constexpr uint8_t group_suite = 1;
constexpr size_t group_header_bytes = 36; // magic(8) + ver(1) + suite(1) + rsv(2) + count(4) + nonce(12) + ct_len(8)
constexpr size_t wrapped_cek_bytes = 32 + 16; // 32B CEK + 16B Poly1305 tag
constexpr size_t recipient_slot_bytes = 32 + mlkem1024_ciphertext_bytes + wrapped_cek_bytes; // 1648

SecureVector derive_wrap_key(span<const byte> ss, span<const byte> kem_ct) {
    const Digest256 salt = sha256(kem_ct);
    const string_view info = "LZRC-GROUP/v1/wrap-cek";
    return hkdf_sha256(ss,
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(info.data()), info.size()),
                       32);
}

array<byte, 12> derive_wrap_nonce(span<const byte> kem_ct) {
    const string_view tag = "LZRC-GROUP/v1/wrap-nonce";
    SecureVector in(tag.size() + kem_ct.size());
    memcpy(in.data(), tag.data(), tag.size());
    memcpy(in.data() + tag.size(), kem_ct.data(), kem_ct.size());
    const Digest256 h = sha256(in.as_span());
    array<byte, 12> n{};
    memcpy(n.data(), h.data(), 12);
    return n;
}

} // namespace

Result<SecureVector> group_seal(span<const span<const byte>> recipient_public_keys,
                                span<const byte> plaintext,
                                span<const byte> associated_data) {
    if (recipient_public_keys.empty() || recipient_public_keys.size() > group_max_recipients) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "recipient count must be between 1 and 1024"));
    }

    set<Digest256> seen;
    vector<Digest256> fingerprints;
    fingerprints.reserve(recipient_public_keys.size());
    for (const auto pk : recipient_public_keys) {
        if (pk.size() != mlkem1024_public_key_bytes || !mlkem1024_validate_public_key(pk)) {
            return unexpected(Error(ErrorCode::invalid_key, "invalid recipient ML-KEM-1024 public key"));
        }
        const Digest256 fp = mlkem1024_fingerprint(pk);
        if (!seen.insert(fp).second) {
            return unexpected(Error(ErrorCode::invalid_argument, "duplicate recipient public key"));
        }
        fingerprints.push_back(fp);
    }

    auto cek = random_bytes(32);
    if (!cek) return unexpected(cek.error());
    auto nonce = random_bytes(12);
    if (!nonce) return unexpected(nonce.error());

    SecureVector header(group_header_bytes);
    detail::put_magic(header.data(), group_magic);
    header.data()[8] = byte{group_version};
    header.data()[9] = byte{group_suite};
    header.data()[10] = byte{0};
    header.data()[11] = byte{0};
    detail::put_u32(header.data() + 12, static_cast<uint32_t>(recipient_public_keys.size()));
    memcpy(header.data() + 16, nonce->data(), 12);
    detail::put_u64(header.data() + 28, static_cast<uint64_t>(plaintext.size() + 16));

    SecureVector slots(recipient_public_keys.size() * recipient_slot_bytes);
    for (size_t i = 0; i < recipient_public_keys.size(); ++i) {
        auto enc = mlkem1024_encapsulate(recipient_public_keys[i]);
        if (!enc) return unexpected(enc.error());

        SecureVector kek = derive_wrap_key(enc->shared_secret.as_span(), span<const byte>(enc->ciphertext));
        const auto wrap_nonce = derive_wrap_nonce(span<const byte>(enc->ciphertext));

        SecureVector wrap_aad(32 + group_header_bytes);
        memcpy(wrap_aad.data(), fingerprints[i].data(), 32);
        memcpy(wrap_aad.data() + 32, header.data(), group_header_bytes);

        auto wrapped = aead_seal(kek.as_span(), wrap_nonce, wrap_aad.as_span(), cek->as_span());
        if (!wrapped) return unexpected(wrapped.error());

        byte* slot = slots.data() + i * recipient_slot_bytes;
        memcpy(slot, fingerprints[i].data(), 32);
        memcpy(slot + 32, enc->ciphertext.data(), mlkem1024_ciphertext_bytes);
        memcpy(slot + 32 + mlkem1024_ciphertext_bytes, wrapped->data(), wrapped_cek_bytes);
    }

    // Bind header + full recipient table hash + caller AAD into payload AEAD
    const Digest256 table_hash = sha256(slots.as_span());
    SecureVector payload_aad(group_header_bytes + 32 + associated_data.size());
    memcpy(payload_aad.data(), header.data(), group_header_bytes);
    memcpy(payload_aad.data() + group_header_bytes, table_hash.data(), 32);
    if (!associated_data.empty()) {
        memcpy(payload_aad.data() + group_header_bytes + 32,
               associated_data.data(),
               associated_data.size());
    }

    auto sealed_body = aead_seal(cek->as_span(), nonce->as_span(), payload_aad.as_span(), plaintext);
    if (!sealed_body) return unexpected(sealed_body.error());

    SecureVector out(header.size() + slots.size() + sealed_body->size());
    size_t pos = 0;
    memcpy(out.data() + pos, header.data(), header.size());
    pos += header.size();
    memcpy(out.data() + pos, slots.data(), slots.size());
    pos += slots.size();
    memcpy(out.data() + pos, sealed_body->data(), sealed_body->size());
    return out;
}

Result<vector<Digest256>> group_list_recipients(span<const byte> group_blob) {
    if (group_blob.size() < group_header_bytes || !detail::has_magic(group_blob, group_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid group header"));
    }
    if (group_blob[8] != byte{group_version} || group_blob[9] != byte{group_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported group version or suite"));
    }
    if (group_blob[10] != byte{0} || group_blob[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "group header has unsupported flags"));
    }
    const uint32_t count = detail::get_u32(group_blob.data() + 12);
    if (count == 0 || count > group_max_recipients) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid group recipient count"));
    }
    const size_t slots_bytes = static_cast<size_t>(count) * recipient_slot_bytes;
    if (group_blob.size() < group_header_bytes + slots_bytes + 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "truncated group container"));
    }
    vector<Digest256> fps;
    fps.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        Digest256 fp{};
        memcpy(fp.data(), group_blob.data() + group_header_bytes + static_cast<size_t>(i) * recipient_slot_bytes, 32);
        fps.push_back(fp);
    }
    return fps;
}

Result<SecureVector> group_open(span<const byte> recipient_public_key,
                                span<const byte> recipient_secret_key,
                                span<const byte> group_blob,
                                span<const byte> associated_data) {
    if (recipient_public_key.size() != mlkem1024_public_key_bytes ||
        recipient_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient keys must be ML-KEM-1024 keys"));
    }
    if (group_blob.size() < group_header_bytes || !detail::has_magic(group_blob, group_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid group header"));
    }
    const span<const byte> header = group_blob.first(group_header_bytes);
    if (header[8] != byte{group_version} || header[9] != byte{group_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported group version or suite"));
    }
    if (header[10] != byte{0} || header[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "group header has unsupported flags"));
    }

    const uint32_t count = detail::get_u32(header.data() + 12);
    if (count == 0 || count > group_max_recipients) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid group recipient count"));
    }
    const uint64_t ct_len = detail::get_u64(header.data() + 28);
    const size_t slots_bytes = static_cast<size_t>(count) * recipient_slot_bytes;
    const size_t prefix = group_header_bytes + slots_bytes;
    if (ct_len < 16 || group_blob.size() < prefix || ct_len != static_cast<uint64_t>(group_blob.size() - prefix)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "group container length mismatch"));
    }

    const Digest256 my_fp = mlkem1024_fingerprint(recipient_public_key);
    const span<const byte> slots = group_blob.subspan(group_header_bytes, slots_bytes);

    SecureVector cek;
    bool found = false;
    for (uint32_t i = 0; i < count; ++i) {
        const span<const byte> slot = slots.subspan(static_cast<size_t>(i) * recipient_slot_bytes, recipient_slot_bytes);
        if (constant_time_equal(slot.first(32), span<const byte>(my_fp))) {
            const span<const byte> kem_ct = slot.subspan(32, mlkem1024_ciphertext_bytes);
            const span<const byte> wrapped = slot.subspan(32 + mlkem1024_ciphertext_bytes, wrapped_cek_bytes);

            auto ss = mlkem1024_decapsulate(kem_ct, recipient_secret_key);
            if (!ss) return unexpected(ss.error());

            SecureVector kek = derive_wrap_key(ss->as_span(), kem_ct);
            const auto wrap_nonce = derive_wrap_nonce(kem_ct);
            SecureVector wrap_aad(32 + group_header_bytes);
            memcpy(wrap_aad.data(), my_fp.data(), 32);
            memcpy(wrap_aad.data() + 32, header.data(), group_header_bytes);

            auto unwrapped = aead_open(kek.as_span(), wrap_nonce, wrap_aad.as_span(), wrapped);
            if (!unwrapped || unwrapped->size() != 32) {
                return unexpected(Error(ErrorCode::authentication_failed, "failed to unwrap group CEK"));
            }
            cek = move(*unwrapped);
            found = true;
            break;
        }
    }
    if (!found) {
        return unexpected(Error(ErrorCode::authentication_failed, "recipient is not authorized for this group"));
    }

    const Digest256 table_hash = sha256(slots);
    SecureVector payload_aad(group_header_bytes + 32 + associated_data.size());
    memcpy(payload_aad.data(), header.data(), group_header_bytes);
    memcpy(payload_aad.data() + group_header_bytes, table_hash.data(), 32);
    if (!associated_data.empty()) {
        memcpy(payload_aad.data() + group_header_bytes + 32,
               associated_data.data(),
               associated_data.size());
    }

    const span<const byte> nonce = header.subspan(16, 12);
    const span<const byte> sealed_body = group_blob.subspan(prefix, static_cast<size_t>(ct_len));
    return aead_open(cek.as_span(), nonce, payload_aad.as_span(), sealed_body);
}

} // namespace lzrc
