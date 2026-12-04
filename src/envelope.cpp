#include "lzrc/envelope.hpp"

#include <cstring>

#include "format.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view envelope_magic = "LZRCENV1";
constexpr string_view envelope_kdf_info = "LZRC-MLKEM/v1/envelope";

constexpr size_t nonce_offset = 12;
constexpr size_t ciphertext_length_offset = 24;
constexpr size_t kem_ciphertext_length_offset = 32;

void put_header(span<byte> header,
                span<const byte> nonce,
                uint64_t ciphertext_length,
                uint32_t kem_ciphertext_length) {
    detail::put_magic(header.data(), envelope_magic);
    header[8] = byte{envelope_version};
    header[9] = byte{envelope_suite};
    header[10] = byte{0};
    header[11] = byte{0};
    memcpy(header.data() + nonce_offset, nonce.data(), nonce.size());
    detail::put_u64(header.data() + ciphertext_length_offset, ciphertext_length);
    detail::put_u32(header.data() + kem_ciphertext_length_offset, kem_ciphertext_length);
}

SecureVector derive_key(span<const byte> shared_secret, span<const byte> kem_ciphertext) {
    const Digest256 salt = sha256(kem_ciphertext);
    return hkdf_sha256(shared_secret,
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(envelope_kdf_info.data()),
                                        envelope_kdf_info.size()),
                       32);
}

} // namespace

Result<SecureVector> seal_envelope(span<const byte> recipient_public_key,
                                   span<const byte> plaintext,
                                   span<const byte> associated_data) {
    if (recipient_public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient public key must be an ML-KEM-1024 key"));
    }
    if (!mlkem1024_validate_public_key(recipient_public_key)) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient public key is not canonically encoded"));
    }

    auto encapsulation = mlkem1024_encapsulate(recipient_public_key);
    if (!encapsulation) {
        return unexpected(encapsulation.error());
    }
    auto nonce = random_bytes(envelope_nonce_bytes);
    if (!nonce) {
        return unexpected(nonce.error());
    }

    SecureVector header(envelope_header_bytes);
    put_header(header.as_span(),
               nonce->as_span(),
               plaintext.size() + 16,
               static_cast<uint32_t>(encapsulation->ciphertext.size()));

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    SecureVector key = derive_key(encapsulation->shared_secret.as_span(),
                                  span<const byte>(encapsulation->ciphertext.data(),
                                                   encapsulation->ciphertext.size()));
    auto sealed = aead_seal(key.as_span(),
                            nonce->as_span(),
                            aad.as_span(),
                            plaintext);
    if (!sealed) {
        return unexpected(sealed.error());
    }

    SecureVector output(header.size() + encapsulation->ciphertext.size() + sealed->size());
    size_t offset = 0;
    memcpy(output.data() + offset, header.data(), header.size());
    offset += header.size();
    memcpy(output.data() + offset, encapsulation->ciphertext.data(), encapsulation->ciphertext.size());
    offset += encapsulation->ciphertext.size();
    memcpy(output.data() + offset, sealed->data(), sealed->size());
    return output;
}

Result<SecureVector> open_envelope(span<const byte> recipient_secret_key,
                                   span<const byte> envelope,
                                   span<const byte> associated_data) {
    if (recipient_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient secret key must be an ML-KEM-1024 key"));
    }
    if (envelope.size() < envelope_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "envelope is shorter than its header"));
    }
    span<const byte> header = envelope.first(envelope_header_bytes);
    if (!detail::has_magic(header, envelope_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "envelope magic does not match"));
    }
    if (header[8] != byte{envelope_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported envelope version"));
    }
    if (header[9] != byte{envelope_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported envelope suite"));
    }
    if (header[10] != byte{0} || header[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "envelope header has unsupported flags"));
    }

    const uint64_t ciphertext_length = detail::get_u64(header.data() + ciphertext_length_offset);
    const uint32_t kem_ciphertext_length = detail::get_u32(header.data() + kem_ciphertext_length_offset);
    if (kem_ciphertext_length != mlkem1024_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unexpected ML-KEM ciphertext length"));
    }
    if (ciphertext_length < 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "ciphertext is shorter than its tag"));
    }
    const size_t prefix_size = envelope_header_bytes + static_cast<size_t>(kem_ciphertext_length);
    if (envelope.size() < prefix_size || ciphertext_length != static_cast<uint64_t>(envelope.size() - prefix_size)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "envelope length does not match its header"));
    }

    const span<const byte> kem_ciphertext = envelope.subspan(envelope_header_bytes, kem_ciphertext_length);
    const span<const byte> sealed_data = envelope.subspan(envelope_header_bytes + kem_ciphertext_length,
                                                          static_cast<size_t>(ciphertext_length));
    const span<const byte> nonce = header.subspan(nonce_offset, envelope_nonce_bytes);

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    auto shared_secret = mlkem1024_decapsulate(kem_ciphertext, recipient_secret_key);
    if (!shared_secret) {
        return unexpected(shared_secret.error());
    }
    SecureVector key = derive_key(shared_secret->as_span(), kem_ciphertext);
    return aead_open(key.as_span(), nonce, aad.as_span(), sealed_data);
}

Result<SecureVector> seal_text(span<const byte> recipient_public_key,
                               string_view text,
                               string_view associated_data) {
    return seal_envelope(recipient_public_key,
                         span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size()),
                         span<const byte>(reinterpret_cast<const byte*>(associated_data.data()),
                                          associated_data.size()));
}

Result<SecureVector> open_text(span<const byte> recipient_secret_key,
                               span<const byte> envelope,
                               string_view associated_data) {
    return open_envelope(recipient_secret_key,
                         envelope,
                         span<const byte>(reinterpret_cast<const byte*>(associated_data.data()),
                                          associated_data.size()));
}

} // namespace lzrc
