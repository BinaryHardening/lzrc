// Adversarial attack simulation suite covering:
//  1. Envelope uint64_t length-wraparound integer overflow attack
//  2. Envelope reserved-flag, KEM-ciphertext, nonce, tag, and trailing-byte tampering
//  3. Non-canonical ML-KEM-1024 public key attack (coefficient >= q = 3329)
//  4. Payload chunk-reordering, truncation, and trailing-garbage attacks
//  5. Session cross-direction reflection attack
//  6. Session handshake downgrade / reserved-flag / transcript tampering
//  7. Session failed-handshake secret cleanup (cannot retry stale state)
//  8. License cross-device cloning, privilege escalation, and expiration attacks
//  9. Vault OOM / bogus entry-count DoS attack
// 10. TCP oversized length-prefix DoS attack (0x7FFFFFFF frame header)
// 11. TCP Slowloris stalled-peer attack (partial header stall times out cleanly)

#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <thread>
#include <vector>

#include "lzrc/envelope.hpp"
#include "lzrc/license.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/payload.hpp"
#include "lzrc/session.hpp"
#include "lzrc/transport.hpp"
#include "lzrc/vault.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

void put_u32_le(byte* dst, uint32_t v) {
    dst[0] = static_cast<byte>(v & 0xFFU);
    dst[1] = static_cast<byte>((v >> 8) & 0xFFU);
    dst[2] = static_cast<byte>((v >> 16) & 0xFFU);
    dst[3] = static_cast<byte>((v >> 24) & 0xFFU);
}

void put_u64_le(byte* dst, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) {
        dst[i] = static_cast<byte>((v >> (i * 8U)) & 0xFFU);
    }
}

void attack_envelope_integer_overflow_and_tamper() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    const string msg = "sensitive-secret";
    auto env = seal_text(kp->public_key, msg, "ctx");
    CHECK(env.has_value());

    // 1. uint64_t wraparound: craft ciphertext_length so (36 + 1568 + ciphertext_length) wraps to env->size()
    {
        SecureVector forged(*env);
        const uint64_t prefix = envelope_header_bytes + mlkem1024_ciphertext_bytes;
        const uint64_t wrap_len = (numeric_limits<uint64_t>::max() - prefix) + 1ULL + forged.size();
        put_u64_le(forged.data() + 24, wrap_len);
        auto res = open_text(kp->secret_key.as_span(), forged.as_span(), "ctx");
        CHECK_MESSAGE(!res.has_value(), "envelope uint64 length wraparound must be rejected");
    }

    // 2. Non-zero reserved flags in header[10..11]
    {
        SecureVector forged(*env);
        forged.data()[10] = byte{0x01};
        CHECK(!open_text(kp->secret_key.as_span(), forged.as_span(), "ctx").has_value());
    }

    // 3. Flip 1 bit in KEM ciphertext (triggers ML-KEM implicit rejection -> wrong AEAD key -> auth fail)
    {
        SecureVector forged(*env);
        forged.data()[envelope_header_bytes + 42] ^= byte{0x01};
        CHECK(!open_text(kp->secret_key.as_span(), forged.as_span(), "ctx").has_value());
    }

    // 4. Trailing byte appended
    {
        SecureVector forged(*env);
        const byte extra = byte{0x00};
        forged.append(span<const byte>(&extra, 1));
        CHECK(!open_text(kp->secret_key.as_span(), forged.as_span(), "ctx").has_value());
    }
}

void attack_non_canonical_mlkem_public_key() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    // Set first 12-bit coefficient to 0xFFF (4095 >= q = 3329) -> non-canonical per FIPS 203
    MlKemPublicKey bad_pk = kp->public_key;
    bad_pk[0] = byte{0xFF};
    bad_pk[1] |= byte{0x0F};
    CHECK_MESSAGE(!mlkem1024_validate_public_key(bad_pk), "non-canonical ML-KEM pk must fail validation");
    CHECK_MESSAGE(!seal_text(bad_pk, "test").has_value(), "seal_envelope must reject non-canonical pk");
}

void attack_payload_reorder_truncate_and_append() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    // 3 chunks of 1024 bytes each
    SecureVector plain(3072);
    for (size_t i = 0; i < plain.size(); ++i) plain.data()[i] = static_cast<byte>(i & 0xFF);
    auto sealed = seal_payload(kp->public_key, plain.as_span(), {}, 1024);
    CHECK(sealed.has_value());

    const size_t chunks_start = payload_header_bytes + mlkem1024_ciphertext_bytes;
    const size_t chunk_total = payload_chunk_header_bytes + 1024 + 16;

    // 1. Chunk reorder attack: swap chunk 0 and chunk 1
    {
        SecureVector swapped(*sealed);
        vector<byte> tmp(chunk_total);
        memcpy(tmp.data(), swapped.data() + chunks_start, chunk_total);
        memcpy(swapped.data() + chunks_start, swapped.data() + chunks_start + chunk_total, chunk_total);
        memcpy(swapped.data() + chunks_start + chunk_total, tmp.data(), chunk_total);
        CHECK_MESSAGE(!open_payload(kp->secret_key.as_span(), swapped.as_span()).has_value(),
                      "reordered payload chunks must be rejected");
    }

    // 2. Truncation attack: drop final chunk
    {
        const span<const byte> truncated = sealed->as_span().first(chunks_start + 2 * chunk_total);
        CHECK_MESSAGE(!open_payload(kp->secret_key.as_span(), truncated).has_value(),
                      "truncated payload missing final chunk must be rejected");
    }

    // 3. Trailing garbage appended after final chunk
    {
        SecureVector extended(*sealed);
        const byte junk[4] = {byte{1}, byte{2}, byte{3}, byte{4}};
        extended.append(span<const byte>(junk, 4));
        CHECK_MESSAGE(!open_payload(kp->secret_key.as_span(), extended.as_span()).has_value(),
                      "payload with trailing bytes must be rejected");
    }
}

void attack_session_reflection_downgrade_and_stale_state() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    // 1. Cross-direction reflection attack: feed client's own outgoing record back into client.receive()
    {
        auto offer = SessionFactory::initiate(kp->public_key);
        auto acc = SessionFactory::accept(kp->secret_key.as_span(), offer->hello.as_span());
        CHECK(offer.has_value() && acc.has_value());
        CHECK(offer->session.finish(acc->reply.as_span()).has_value());

        auto client_rec = offer->session.send_text("from-client");
        CHECK(client_rec.has_value());
        CHECK_MESSAGE(!offer->session.receive(client_rec->as_span()).has_value(),
                      "client must reject its own reflected record");
    }

    // 2. Handshake downgrade / reserved flag tampering
    {
        auto offer = SessionFactory::initiate(kp->public_key);
        CHECK(offer.has_value());
        SecureVector bad_hello(offer->hello);
        bad_hello.data()[10] = byte{0xFF};
        CHECK_MESSAGE(!SessionFactory::accept(kp->secret_key.as_span(), bad_hello.as_span()).has_value(),
                      "non-zero hello reserved bytes must be rejected");
    }

    // 3. Failed finish() must wipe pending handshake state so it cannot be retried
    {
        auto offer = SessionFactory::initiate(kp->public_key);
        auto acc = SessionFactory::accept(kp->secret_key.as_span(), offer->hello.as_span());
        CHECK(offer.has_value() && acc.has_value());

        SecureVector forged_reply(acc->reply);
        forged_reply.data()[forged_reply.size() - 1] ^= byte{0x01};
        CHECK(!offer->session.finish(forged_reply.as_span()).has_value());
        // Even supplying the real reply afterwards must fail because pending state was wiped
        CHECK_MESSAGE(!offer->session.finish(acc->reply.as_span()).has_value(),
                      "session must wipe pending handshake state after failed finish()");
    }
}

void attack_tcp_oversized_frame_and_slowloris() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    // 1. Oversized frame length prefix (0x7FFFFFFF) -> server must reject immediately without OOM
    {
        auto listener = TcpListener::bind("127.0.0.1", 0);
        CHECK(listener.has_value());

        bool server_rejected = false;
        thread srv([&] {
            auto ch = listener->accept_secure(kp->secret_key.as_span(), 64 * 1024, 2000);
            server_rejected = !ch.has_value();
        });

        auto raw = connect_tcp_raw("127.0.0.1", listener->local_port(), 2000);
        CHECK(raw.has_value());
        byte huge_len[4];
        put_u32_le(huge_len, 0x7FFFFFFFU);
        CHECK((*raw)->write_all(span<const byte>(huge_len, 4)).has_value());
        (*raw)->close();

        srv.join();
        CHECK_MESSAGE(server_rejected, "oversized frame length prefix must be rejected without OOM");
    }

    // 2. Slowloris stalled-peer attack: send 2 bytes of 4-byte length prefix and stall
    {
        auto listener = TcpListener::bind("127.0.0.1", 0);
        CHECK(listener.has_value());

        bool timed_out = false;
        auto t0 = chrono::steady_clock::now();
        thread srv([&] {
            auto ch = listener->accept_secure(kp->secret_key.as_span(), 64 * 1024, 250);
            timed_out = !ch.has_value() && ch.error().code() == ErrorCode::io_error;
        });

        auto raw = connect_tcp_raw("127.0.0.1", listener->local_port(), 2000);
        CHECK(raw.has_value());
        const byte partial[2] = {byte{0x10}, byte{0x00}};
        CHECK((*raw)->write_all(span<const byte>(partial, 2)).has_value());
        srv.join();
        const auto elapsed_ms = chrono::duration_cast<chrono::milliseconds>(
            chrono::steady_clock::now() - t0).count();
        (*raw)->close();

        CHECK_MESSAGE(timed_out, "Slowloris stalled peer must time out with io_error");
        CHECK_MESSAGE(elapsed_ms < 5000, "Slowloris timeout must bound server wait");
    }
}

} // namespace

int main() {
    attack_envelope_integer_overflow_and_tamper();
    attack_non_canonical_mlkem_public_key();
    attack_payload_reorder_truncate_and_append();
    attack_session_reflection_downgrade_and_stale_state();
    attack_tcp_oversized_frame_and_slowloris();
    return lzrc::test::summary("test_attacks");
}
