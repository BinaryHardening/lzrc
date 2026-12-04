#include "lzrc/session.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

#include "format.hpp"
#include "lzrc/crypto.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view handshake_magic = "LZRCHLO1";
constexpr string_view record_magic = "LZRCREC1";
constexpr string_view session_kdf_info = "LZRC-MLKEM/v1/session";
constexpr uint8_t session_version = 1;
constexpr uint8_t session_suite = 1;
constexpr uint8_t record_type_data = 1;

constexpr size_t hello_client_random_offset = 12;
constexpr size_t hello_kem_ciphertext_offset = 44;
constexpr size_t reply_server_random_offset = 12;
constexpr size_t reply_confirmation_offset = 44;
constexpr size_t record_type_offset = 9;
constexpr size_t record_sequence_offset = 12;
constexpr size_t record_length_offset = 20;
constexpr size_t record_payload_offset = 24;

struct DerivedKeys {
    SecureArray<32> initiator_to_responder_key;
    SecureArray<32> responder_to_initiator_key;
    SecureArray<32> confirmation_key;
    SecureArray<4> initiator_to_responder_nonce;
    SecureArray<4> responder_to_initiator_nonce;
};

SecureVector expand_label(span<const byte> prk, string_view label, size_t length) {
    SecureVector input(label.size() + 1);
    memcpy(input.data(), label.data(), label.size());
    input.data()[label.size()] = byte{1};
    const Digest256 block = hmac_sha256(prk, input.as_span());
    SecureVector output(length);
    memcpy(output.data(), block.data(), min(length, block.size()));
    return output;
}

DerivedKeys derive_keys(span<const byte> shared_secret,
                        span<const byte> client_random,
                        span<const byte> server_random) {
    array<byte, 64> salt_input{};
    memcpy(salt_input.data(), client_random.data(), client_random.size());
    memcpy(salt_input.data() + client_random.size(), server_random.data(), server_random.size());
    const Digest256 salt = sha256(span<const byte>(salt_input.data(), salt_input.size()));

    SecureVector prk = hkdf_sha256(shared_secret,
                                   span<const byte>(salt.data(), salt.size()),
                                   span<const byte>(reinterpret_cast<const byte*>(session_kdf_info.data()),
                                                    session_kdf_info.size()),
                                   32);
    DerivedKeys keys;
    SecureVector material;

    material = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-key", 32);
    memcpy(keys.initiator_to_responder_key.data(), material.data(), 32);
    material = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-key", 32);
    memcpy(keys.responder_to_initiator_key.data(), material.data(), 32);
    material = expand_label(prk.as_span(), "LZRC-MLKEM/v1/confirm-key", 32);
    memcpy(keys.confirmation_key.data(), material.data(), 32);
    material = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-nonce", 4);
    memcpy(keys.initiator_to_responder_nonce.data(), material.data(), 4);
    material = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-nonce", 4);
    memcpy(keys.responder_to_initiator_nonce.data(), material.data(), 4);
    secure_zero(salt_input.data(), salt_input.size());
    return keys;
}

Digest256 make_transcript(span<const byte> hello, span<const byte> reply_prefix) {
    SecureVector combined(hello.size() + reply_prefix.size());
    memcpy(combined.data(), hello.data(), hello.size());
    memcpy(combined.data() + hello.size(), reply_prefix.data(), reply_prefix.size());
    return sha256(combined.as_span());
}

array<byte, 12> make_nonce(span<const byte> prefix, uint64_t sequence) {
    array<byte, 12> nonce{};
    memcpy(nonce.data(), prefix.data(), prefix.size());
    for (unsigned index = 0; index < 8; ++index) {
        nonce[prefix.size() + index] = static_cast<byte>((sequence >> (56U - index * 8U)) & 0xffU);
    }
    return nonce;
}

Result<SecureVector> seal_record(span<const byte> key,
                                 span<const byte> nonce_prefix,
                                 const Digest256& transcript,
                                 uint64_t sequence,
                                 span<const byte> plaintext) {
    if (plaintext.size() > session_max_record_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "session record is too large"));
    }
    SecureVector header(session_record_header_bytes);
    detail::put_magic(header.data(), record_magic);
    header.data()[8] = byte{session_version};
    header.data()[record_type_offset] = byte{record_type_data};
    header.data()[10] = byte{0};
    header.data()[11] = byte{0};
    detail::put_u64(header.data() + record_sequence_offset, sequence);
    detail::put_u32(header.data() + record_length_offset,
                    static_cast<uint32_t>(plaintext.size() + 16));

    const array<byte, 12> nonce = make_nonce(nonce_prefix, sequence);
    SecureVector aad(transcript.size() + header.size());
    memcpy(aad.data(), transcript.data(), transcript.size());
    memcpy(aad.data() + transcript.size(), header.data(), header.size());

    auto sealed = aead_seal(key, span<const byte>(nonce.data(), nonce.size()), aad.as_span(), plaintext);
    if (!sealed) {
        return unexpected(sealed.error());
    }

    SecureVector record(header.size() + sealed->size());
    memcpy(record.data(), header.data(), header.size());
    memcpy(record.data() + header.size(), sealed->data(), sealed->size());
    return record;
}

Result<SecureVector> open_record(span<const byte> key,
                                 span<const byte> nonce_prefix,
                                 const Digest256& transcript,
                                 uint64_t expected_sequence,
                                 span<const byte> record) {
    if (record.size() < session_record_header_bytes + 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "session record is too short"));
    }
    if (!detail::has_magic(record, record_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "session record magic does not match"));
    }
    if (record[8] != byte{session_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported session record version"));
    }
    if (record[record_type_offset] != byte{record_type_data}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unsupported session record type"));
    }
    if (record[10] != byte{0} || record[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "session record has unsupported flags"));
    }
    const uint64_t sequence = detail::get_u64(record.data() + record_sequence_offset);
    if (sequence != expected_sequence) {
        return unexpected(Error(ErrorCode::authentication_failed, "session record is out of order or replayed"));
    }
    const uint32_t sealed_length = detail::get_u32(record.data() + record_length_offset);
    if (sealed_length < 16 || sealed_length != record.size() - session_record_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "session record length does not match its header"));
    }

    const array<byte, 12> nonce = make_nonce(nonce_prefix, sequence);
    SecureVector aad(transcript.size() + session_record_header_bytes);
    memcpy(aad.data(), transcript.data(), transcript.size());
    memcpy(aad.data() + transcript.size(), record.data(), session_record_header_bytes);

    return aead_open(key,
                     span<const byte>(nonce.data(), nonce.size()),
                     aad.as_span(),
                     record.subspan(session_record_header_bytes, sealed_length));
}

} // namespace

Result<SessionOffer> SessionFactory::initiate(span<const byte> responder_public_key) {
    if (responder_public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "responder public key must be an ML-KEM-1024 key"));
    }
    auto encapsulation = mlkem1024_encapsulate(responder_public_key);
    if (!encapsulation) {
        return unexpected(encapsulation.error());
    }
    auto client_random = random_bytes(32);
    if (!client_random) {
        return unexpected(client_random.error());
    }

    SecureVector hello(session_hello_bytes);
    detail::put_magic(hello.data(), handshake_magic);
    hello.data()[8] = byte{session_version};
    hello.data()[9] = byte{session_suite};
    hello.data()[10] = byte{0};
    hello.data()[11] = byte{0};
    memcpy(hello.data() + hello_client_random_offset, client_random->data(), client_random->size());
    memcpy(hello.data() + hello_kem_ciphertext_offset,
           encapsulation->ciphertext.data(),
           encapsulation->ciphertext.size());

    Session session;
    session.role_ = Session::Role::initiator;
    session.pending_secret_ = move(encapsulation->shared_secret);
    session.pending_hello_ = hello;
    return SessionOffer{move(hello), move(session)};
}

Result<SessionAccept> SessionFactory::accept(span<const byte> responder_secret_key, span<const byte> client_hello) {
    if (responder_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "responder secret key must be an ML-KEM-1024 key"));
    }
    if (client_hello.size() != session_hello_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "client hello has an unexpected length"));
    }
    if (!detail::has_magic(client_hello, handshake_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "client hello magic does not match"));
    }
    if (client_hello[8] != byte{session_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported session version"));
    }
    if (client_hello[9] != byte{session_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported session suite"));
    }
    if (client_hello[10] != byte{0} || client_hello[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "client hello has unsupported flags"));
    }

    const span<const byte> client_random = client_hello.subspan(hello_client_random_offset, 32);
    const span<const byte> kem_ciphertext = client_hello.subspan(hello_kem_ciphertext_offset,
                                                                  mlkem1024_ciphertext_bytes);
    auto shared_secret = mlkem1024_decapsulate(kem_ciphertext, responder_secret_key);
    if (!shared_secret) {
        return unexpected(shared_secret.error());
    }
    auto server_random = random_bytes(32);
    if (!server_random) {
        return unexpected(server_random.error());
    }

    SecureVector reply_prefix(reply_confirmation_offset);
    detail::put_magic(reply_prefix.data(), handshake_magic);
    reply_prefix.data()[8] = byte{session_version};
    reply_prefix.data()[9] = byte{session_suite};
    reply_prefix.data()[10] = byte{0};
    reply_prefix.data()[11] = byte{0};
    memcpy(reply_prefix.data() + reply_server_random_offset, server_random->data(), server_random->size());

    const Digest256 transcript = make_transcript(client_hello, reply_prefix.as_span());
    DerivedKeys keys = derive_keys(shared_secret->as_span(), client_random, server_random->as_span());
    const Digest256 confirmation = hmac_sha256(keys.confirmation_key.as_span(),
                                               span<const byte>(transcript.data(), transcript.size()));

    SecureVector reply(session_reply_bytes);
    memcpy(reply.data(), reply_prefix.data(), reply_prefix.size());
    memcpy(reply.data() + reply_confirmation_offset, confirmation.data(), confirmation.size());

    Session session;
    session.role_ = Session::Role::responder;
    session.send_key_ = move(keys.responder_to_initiator_key);
    session.recv_key_ = move(keys.initiator_to_responder_key);
    session.send_nonce_prefix_ = move(keys.responder_to_initiator_nonce);
    session.recv_nonce_prefix_ = move(keys.initiator_to_responder_nonce);
    session.transcript_ = transcript;
    session.established_ = true;
    return SessionAccept{move(reply), move(session)};
}

Result<void> Session::finish(span<const byte> server_reply) {
    if (role_ != Role::initiator || established_) {
        return unexpected(Error(ErrorCode::invalid_argument, "session is not an unestablished initiator"));
    }
    if (server_reply.size() != session_reply_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "server reply has an unexpected length"));
    }
    if (!detail::has_magic(server_reply, handshake_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "server reply magic does not match"));
    }
    if (server_reply[8] != byte{session_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported session version"));
    }
    if (server_reply[9] != byte{session_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported session suite"));
    }
    if (server_reply[10] != byte{0} || server_reply[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "server reply has unsupported flags"));
    }
    if (pending_hello_.size() != session_hello_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "session handshake state is already consumed"));
    }

    const span<const byte> server_random = server_reply.subspan(reply_server_random_offset, 32);
    const span<const byte> client_random = pending_hello_.as_span().subspan(hello_client_random_offset, 32);
    const Digest256 transcript = make_transcript(pending_hello_.as_span(), server_reply.first(reply_confirmation_offset));
    DerivedKeys keys = derive_keys(pending_secret_.as_span(), client_random, server_random);
    const Digest256 expected_confirmation = hmac_sha256(keys.confirmation_key.as_span(),
                                                        span<const byte>(transcript.data(), transcript.size()));
    const bool valid = constant_time_equal(expected_confirmation,
                                           server_reply.subspan(reply_confirmation_offset, 32));
    pending_secret_.raw().fill(byte{0});
    pending_hello_.clear();
    if (!valid) {
        return unexpected(Error(ErrorCode::authentication_failed, "server confirmation did not verify"));
    }

    send_key_ = move(keys.initiator_to_responder_key);
    recv_key_ = move(keys.responder_to_initiator_key);
    send_nonce_prefix_ = move(keys.initiator_to_responder_nonce);
    recv_nonce_prefix_ = move(keys.responder_to_initiator_nonce);
    transcript_ = transcript;
    established_ = true;
    return {};
}

Result<SecureVector> Session::send(span<const byte> plaintext) {
    if (!established_) {
        return unexpected(Error(ErrorCode::invalid_argument, "session is not established"));
    }
    if (send_sequence_ == numeric_limits<uint64_t>::max()) {
        return unexpected(Error(ErrorCode::invalid_argument, "session send sequence is exhausted"));
    }
    auto record = seal_record(send_key_.as_span(),
                              send_nonce_prefix_.as_span(),
                              transcript_,
                              send_sequence_,
                              plaintext);
    if (record) {
        ++send_sequence_;
    }
    return record;
}

Result<SecureVector> Session::receive(span<const byte> record) {
    if (!established_) {
        return unexpected(Error(ErrorCode::invalid_argument, "session is not established"));
    }
    if (recv_sequence_ == numeric_limits<uint64_t>::max()) {
        return unexpected(Error(ErrorCode::invalid_argument, "session receive sequence is exhausted"));
    }
    auto plaintext = open_record(recv_key_.as_span(),
                                 recv_nonce_prefix_.as_span(),
                                 transcript_,
                                 recv_sequence_,
                                 record);
    if (plaintext) {
        ++recv_sequence_;
    }
    return plaintext;
}

Result<SecureVector> Session::send_text(string_view text) {
    return send(span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size()));
}

Result<SecureVector> Session::rekey_initiate(span<const byte> peer_public_key) {
    if (!established_) {
        return unexpected(Error(ErrorCode::invalid_argument, "session is not established"));
    }
    auto enc = mlkem1024_encapsulate(peer_public_key);
    if (!enc) return unexpected(enc.error());

    // Transmit the fresh ML-KEM-1024 ciphertext authenticated under current session keys.
    auto record = send(span<const byte>(enc->ciphertext));
    if (!record) return unexpected(record.error());

    // Ratchet both directional keys using (send_key || recv_key || new_mlkem_ss)
    // and bind the new ML-KEM ciphertext into the transcript.
    SecureVector ikm(32 + 32 + 32);
    if (role_ == Role::initiator) {
        memcpy(ikm.data(), send_key_.data(), 32);
        memcpy(ikm.data() + 32, recv_key_.data(), 32);
    } else {
        memcpy(ikm.data(), recv_key_.data(), 32);
        memcpy(ikm.data() + 32, send_key_.data(), 32);
    }
    memcpy(ikm.data() + 64, enc->shared_secret.data(), 32);

    SecureVector next_tx(transcript_.size() + enc->ciphertext.size());
    memcpy(next_tx.data(), transcript_.data(), transcript_.size());
    memcpy(next_tx.data() + transcript_.size(), enc->ciphertext.data(), enc->ciphertext.size());
    const Digest256 new_transcript = sha256(next_tx.as_span());

    const string_view rekey_info = "LZRC-MLKEM/v1/rekey";
    SecureVector prk = hkdf_sha256(
        ikm.as_span(),
        span<const byte>(new_transcript.data(), new_transcript.size()),
        span<const byte>(reinterpret_cast<const byte*>(rekey_info.data()), rekey_info.size()),
        32);

    SecureVector i2s_k = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-key", 32);
    SecureVector s2i_k = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-key", 32);
    SecureVector i2s_n = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-nonce", 4);
    SecureVector s2i_n = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-nonce", 4);

    if (role_ == Role::initiator) {
        memcpy(send_key_.data(), i2s_k.data(), 32);
        memcpy(recv_key_.data(), s2i_k.data(), 32);
        memcpy(send_nonce_prefix_.data(), i2s_n.data(), 4);
        memcpy(recv_nonce_prefix_.data(), s2i_n.data(), 4);
    } else {
        memcpy(send_key_.data(), s2i_k.data(), 32);
        memcpy(recv_key_.data(), i2s_k.data(), 32);
        memcpy(send_nonce_prefix_.data(), s2i_n.data(), 4);
        memcpy(recv_nonce_prefix_.data(), i2s_n.data(), 4);
    }
    transcript_ = new_transcript;
    send_sequence_ = 0;
    recv_sequence_ = 0;
    ++epoch_;
    return record;
}

Result<void> Session::rekey_accept(span<const byte> own_secret_key, span<const byte> rekey_record) {
    if (!established_) {
        return unexpected(Error(ErrorCode::invalid_argument, "session is not established"));
    }
    auto ct = receive(rekey_record);
    if (!ct) return unexpected(ct.error());
    if (ct->size() != mlkem1024_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::invalid_ciphertext, "rekey record did not contain an ML-KEM-1024 ciphertext"));
    }

    auto ss = mlkem1024_decapsulate(ct->as_span(), own_secret_key);
    if (!ss) return unexpected(ss.error());

    SecureVector ikm(32 + 32 + 32);
    if (role_ == Role::initiator) {
        memcpy(ikm.data(), send_key_.data(), 32);
        memcpy(ikm.data() + 32, recv_key_.data(), 32);
    } else {
        memcpy(ikm.data(), recv_key_.data(), 32);
        memcpy(ikm.data() + 32, send_key_.data(), 32);
    }
    memcpy(ikm.data() + 64, ss->data(), 32);

    SecureVector next_tx(transcript_.size() + ct->size());
    memcpy(next_tx.data(), transcript_.data(), transcript_.size());
    memcpy(next_tx.data() + transcript_.size(), ct->data(), ct->size());
    const Digest256 new_transcript = sha256(next_tx.as_span());

    const string_view rekey_info = "LZRC-MLKEM/v1/rekey";
    SecureVector prk = hkdf_sha256(
        ikm.as_span(),
        span<const byte>(new_transcript.data(), new_transcript.size()),
        span<const byte>(reinterpret_cast<const byte*>(rekey_info.data()), rekey_info.size()),
        32);

    SecureVector i2s_k = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-key", 32);
    SecureVector s2i_k = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-key", 32);
    SecureVector i2s_n = expand_label(prk.as_span(), "LZRC-MLKEM/v1/i2s-nonce", 4);
    SecureVector s2i_n = expand_label(prk.as_span(), "LZRC-MLKEM/v1/s2i-nonce", 4);

    if (role_ == Role::initiator) {
        memcpy(send_key_.data(), i2s_k.data(), 32);
        memcpy(recv_key_.data(), s2i_k.data(), 32);
        memcpy(send_nonce_prefix_.data(), i2s_n.data(), 4);
        memcpy(recv_nonce_prefix_.data(), s2i_n.data(), 4);
    } else {
        memcpy(send_key_.data(), s2i_k.data(), 32);
        memcpy(recv_key_.data(), i2s_k.data(), 32);
        memcpy(send_nonce_prefix_.data(), s2i_n.data(), 4);
        memcpy(recv_nonce_prefix_.data(), i2s_n.data(), 4);
    }
    transcript_ = new_transcript;
    send_sequence_ = 0;
    recv_sequence_ = 0;
    ++epoch_;
    return {};
}

} // namespace lzrc
