#include "lzrc/onion.hpp"

#include <cstring>

#include "format.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view onion_magic = "LZRCONI1";
constexpr uint8_t onion_version = 1;
constexpr uint8_t onion_flag_final = 0x01;
constexpr size_t onion_max_hop_id_bytes = 256;
// magic(8) + ver(1) + flags(1) + rsv(2) + hop_index(1) + kem_ct(1568) + nonce(12) + ct_len(8)
constexpr size_t onion_header_bytes = 8 + 1 + 1 + 2 + 1 + mlkem1024_ciphertext_bytes + 12 + 8;

void put_be16(byte* out, uint16_t v) noexcept {
    out[0] = static_cast<byte>((v >> 8) & 0xFFU);
    out[1] = static_cast<byte>(v & 0xFFU);
}

uint16_t get_be16(const byte* in) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(in[0]) << 8) |
                                 static_cast<uint16_t>(in[1]));
}

SecureVector derive_hop_key(span<const byte> kem_ss, span<const byte> kem_ct, uint8_t hop_index) {
    const Digest256 salt = sha256(kem_ct);
    string info = "LZRC-ONION/v1/hop-";
    info += to_string(hop_index);
    return hkdf_sha256(kem_ss,
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(info.data()), info.size()),
                       32);
}

Result<SecureVector> wrap_one_layer(span<const byte> hop_pk,
                                    uint8_t hop_index,
                                    bool is_final,
                                    string_view next_hop,
                                    span<const byte> inner_payload,
                                    span<const byte> final_aad) {
    if (next_hop.size() > onion_max_hop_id_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "onion hop_id exceeds 256 bytes"));
    }

    auto enc = mlkem1024_encapsulate(hop_pk);
    if (!enc) return unexpected(enc.error());

    auto nonce = random_bytes(12);
    if (!nonce) return unexpected(nonce.error());

    SecureVector key = derive_hop_key(enc->shared_secret.as_span(),
                                      span<const byte>(enc->ciphertext),
                                      hop_index);

    // Inner plaintext: next_hop_len(2) | next_hop | inner_payload
    SecureVector layer_plain(2U + next_hop.size() + inner_payload.size());
    put_be16(layer_plain.data(), static_cast<uint16_t>(next_hop.size()));
    if (!next_hop.empty()) {
        memcpy(layer_plain.data() + 2, next_hop.data(), next_hop.size());
    }
    if (!inner_payload.empty()) {
        memcpy(layer_plain.data() + 2 + next_hop.size(), inner_payload.data(), inner_payload.size());
    }

    const uint64_t ct_len = static_cast<uint64_t>(layer_plain.size() + 16U);
    SecureVector header(onion_header_bytes);
    size_t pos = 0;
    detail::put_magic(header.data() + pos, onion_magic);
    pos += 8;
    header.data()[pos++] = byte{onion_version};
    header.data()[pos++] = byte{is_final ? onion_flag_final : uint8_t{0}};
    header.data()[pos++] = byte{0};
    header.data()[pos++] = byte{0};
    header.data()[pos++] = byte{hop_index};
    memcpy(header.data() + pos, enc->ciphertext.data(), mlkem1024_ciphertext_bytes);
    pos += mlkem1024_ciphertext_bytes;
    memcpy(header.data() + pos, nonce->data(), 12);
    pos += 12;
    detail::put_u64(header.data() + pos, ct_len);

    const span<const byte> extra_aad = is_final ? final_aad : span<const byte>{};
    SecureVector aad(header.size() + extra_aad.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!extra_aad.empty()) {
        memcpy(aad.data() + header.size(), extra_aad.data(), extra_aad.size());
    }

    auto sealed = aead_seal(key.as_span(), nonce->as_span(), aad.as_span(), layer_plain.as_span());
    if (!sealed) return unexpected(sealed.error());

    SecureVector out(header.size() + sealed->size());
    memcpy(out.data(), header.data(), header.size());
    memcpy(out.data() + header.size(), sealed->data(), sealed->size());
    return out;
}

} // namespace

Result<SecureVector> onion_wrap(span<const OnionHop> route,
                                span<const byte> plaintext,
                                span<const byte> associated_data) {
    if (route.empty() || route.size() > onion_max_hops) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "onion route must have between 1 and 8 hops"));
    }
    for (const auto& hop : route) {
        if (hop.hop_id.empty() || hop.hop_id.size() > onion_max_hop_id_bytes) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid onion hop_id"));
        }
        if (hop.public_key.size() != mlkem1024_public_key_bytes ||
            !mlkem1024_validate_public_key(hop.public_key)) {
            return unexpected(Error(ErrorCode::invalid_key, "invalid ML-KEM-1024 public key in onion route"));
        }
    }

    // Wrap from innermost (final destination) to outermost (entry hop)
    const size_t last = route.size() - 1U;
    auto current = wrap_one_layer(route[last].public_key,
                                  static_cast<uint8_t>(last),
                                  true,
                                  "",
                                  plaintext,
                                  associated_data);
    if (!current) return unexpected(current.error());

    for (size_t i = last; i > 0; --i) {
        const size_t idx = i - 1U;
        auto wrapped = wrap_one_layer(route[idx].public_key,
                                      static_cast<uint8_t>(idx),
                                      false,
                                      route[i].hop_id,
                                      current->as_span(),
                                      {});
        if (!wrapped) return unexpected(wrapped.error());
        current = move(*wrapped);
    }

    return current;
}

Result<OnionLayer> onion_peel(span<const byte> hop_secret_key,
                              span<const byte> onion_packet,
                              span<const byte> associated_data) {
    if (hop_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "hop secret key must be an ML-KEM-1024 secret key"));
    }
    if (onion_packet.size() < onion_header_bytes + 16U || !detail::has_magic(onion_packet, onion_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid onion packet header"));
    }
    if (onion_packet[8] != byte{onion_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported onion version"));
    }
    const uint8_t flags = static_cast<uint8_t>(onion_packet[9]);
    if ((flags & ~onion_flag_final) != 0 || onion_packet[10] != byte{0} || onion_packet[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unsupported onion header flags"));
    }
    const bool is_final = (flags & onion_flag_final) != 0;
    const uint8_t hop_index = static_cast<uint8_t>(onion_packet[12]);
    if (hop_index >= onion_max_hops) {
        return unexpected(Error(ErrorCode::malformed_envelope, "onion hop_index out of range"));
    }

    const span<const byte> kem_ct = onion_packet.subspan(13, mlkem1024_ciphertext_bytes);
    const span<const byte> nonce = onion_packet.subspan(13 + mlkem1024_ciphertext_bytes, 12);
    const uint64_t ct_len = detail::get_u64(onion_packet.data() + onion_header_bytes - 8U);
    if (ct_len < 18U || ct_len != static_cast<uint64_t>(onion_packet.size() - onion_header_bytes)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "onion ciphertext length mismatch"));
    }

    auto ss = mlkem1024_decapsulate(kem_ct, hop_secret_key);
    if (!ss) return unexpected(ss.error());

    SecureVector key = derive_hop_key(ss->as_span(), kem_ct, hop_index);

    const span<const byte> header = onion_packet.first(onion_header_bytes);
    const span<const byte> extra_aad = is_final ? associated_data : span<const byte>{};
    SecureVector aad(header.size() + extra_aad.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!extra_aad.empty()) {
        memcpy(aad.data() + header.size(), extra_aad.data(), extra_aad.size());
    }

    auto opened = aead_open(key.as_span(), nonce, aad.as_span(), onion_packet.subspan(onion_header_bytes));
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "onion layer authentication failed (wrong hop key or tampered packet)"));
    }
    if (opened->size() < 2U) {
        return unexpected(Error(ErrorCode::malformed_envelope, "malformed onion inner payload"));
    }
    const uint16_t next_len = get_be16(opened->data());
    if (next_len > onion_max_hop_id_bytes || 2U + next_len > opened->size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid onion next_hop length"));
    }
    if (is_final && next_len != 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "final onion layer must not have next_hop"));
    }
    if (!is_final && next_len == 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "intermediate onion layer missing next_hop"));
    }

    OnionLayer layer;
    layer.is_final = is_final;
    layer.hop_index = hop_index;
    if (next_len > 0) {
        layer.next_hop.assign(reinterpret_cast<const char*>(opened->data() + 2), next_len);
    }
    layer.payload.assign(opened->as_span().subspan(2U + next_len));
    return layer;
}

} // namespace lzrc
