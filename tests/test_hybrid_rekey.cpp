#include <array>
#include <cstring>
#include <string>
#include <vector>

#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/hybrid.hpp"
#include "lzrc/lzrc.h"
#include "lzrc/session.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

vector<byte> from_hex(string_view hex) {
    vector<byte> out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return static_cast<uint8_t>(c - 'A' + 10);
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<byte>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

void test_rfc7748_vectors() {
    // RFC 7748 Section 6.1 Test Vector 1
    {
        auto s = from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        auto u = from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        auto expected = from_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        auto got = x25519(s, u);
        CHECK(got.has_value());
        CHECK(memcmp(got->data(), expected.data(), 32) == 0);
    }

    // RFC 7748 Section 6.1 Test Vector 2
    {
        auto s = from_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        auto u = from_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        auto expected = from_hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        auto got = x25519(s, u);
        CHECK(got.has_value());
        CHECK(memcmp(got->data(), expected.data(), 32) == 0);
    }

    // RFC 7748 low-order point rejection (all-zero output)
    {
        auto s = from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        array<byte, 32> zero_point{};
        CHECK_MESSAGE(!x25519(s, zero_point).has_value(), "all-zero X25519 point must be rejected");
        array<byte, 32> one_point{};
        one_point[0] = byte{1};
        CHECK_MESSAGE(!x25519(s, one_point).has_value(), "order-2 X25519 point must be rejected");
    }
}

void test_hybrid_kem_and_envelope() {
    auto kp = hybrid_generate();
    CHECK(kp.has_value());

    auto enc = hybrid_encapsulate(kp->public_key);
    CHECK(enc.has_value());

    auto dec = hybrid_decapsulate(enc->ciphertext, kp->secret_key.as_span());
    CHECK(dec.has_value());
    CHECK(constant_time_equal(enc->shared_secret.as_span(), dec->as_span()));

    // Flip 1 bit in ML-KEM half -> different combined secret
    {
        HybridCiphertext bad = enc->ciphertext;
        bad[10] ^= byte{0x01};
        auto dec_bad = hybrid_decapsulate(bad, kp->secret_key.as_span());
        CHECK(dec_bad.has_value());
        CHECK(!constant_time_equal(enc->shared_secret.as_span(), dec_bad->as_span()));
    }

    // Flip 1 bit in X25519 half -> different combined secret
    {
        HybridCiphertext bad = enc->ciphertext;
        bad[mlkem1024_ciphertext_bytes + 5] ^= byte{0x01};
        auto dec_bad = hybrid_decapsulate(bad, kp->secret_key.as_span());
        if (dec_bad.has_value()) {
            CHECK(!constant_time_equal(enc->shared_secret.as_span(), dec_bad->as_span()));
        } else {
            CHECK(true);
        }
    }

    // Hybrid envelope round-trip + tamper check
    const string msg = "enterprise hybrid X25519 + ML-KEM-1024 secret";
    const string aad = "cnsa-2.0|hybrid";
    const span<const byte> msg_b(reinterpret_cast<const byte*>(msg.data()), msg.size());
    const span<const byte> aad_b(reinterpret_cast<const byte*>(aad.data()), aad.size());

    auto sealed = hybrid_seal_envelope(kp->public_key, msg_b, aad_b);
    CHECK(sealed.has_value());

    auto opened = hybrid_open_envelope(kp->secret_key.as_span(), sealed->as_span(), aad_b);
    CHECK(opened.has_value());
    CHECK(opened->to_string() == msg);

    // Wrong AAD fails
    const string wrong_aad = "other";
    CHECK(!hybrid_open_envelope(
               kp->secret_key.as_span(),
               sealed->as_span(),
               span<const byte>(reinterpret_cast<const byte*>(wrong_aad.data()), wrong_aad.size()))
               .has_value());

    // C ABI hybrid round-trip
    vector<uint8_t> c_pk(LZRC_HYBRID_PUBLIC_KEY_BYTES);
    vector<uint8_t> c_sk(LZRC_HYBRID_SECRET_KEY_BYTES);
    lzrc_error err{};
    CHECK(lzrc_hybrid_keypair_generate(c_pk.data(), c_sk.data(), &err) == 0);
    lzrc_buffer c_env{};
    CHECK(lzrc_hybrid_seal_envelope(c_pk.data(),
                                    reinterpret_cast<const uint8_t*>(msg.data()),
                                    msg.size(),
                                    reinterpret_cast<const uint8_t*>(aad.data()),
                                    aad.size(),
                                    &c_env,
                                    &err) == 0);
    lzrc_buffer c_plain{};
    CHECK(lzrc_hybrid_open_envelope(c_sk.data(),
                                    c_env.data,
                                    c_env.len,
                                    reinterpret_cast<const uint8_t*>(aad.data()),
                                    aad.size(),
                                    &c_plain,
                                    &err) == 0);
    CHECK(c_plain.len == msg.size());
    CHECK(memcmp(c_plain.data, msg.data(), msg.size()) == 0);
    lzrc_buffer_free(c_plain);
    lzrc_buffer_free(c_env);
}

void test_session_pq_rekey() {
    auto server_kp = mlkem1024_generate();
    CHECK(server_kp.has_value());

    auto offer = SessionFactory::initiate(server_kp->public_key);
    auto acc = SessionFactory::accept(server_kp->secret_key.as_span(), offer->hello.as_span());
    CHECK(offer.has_value() && acc.has_value());
    CHECK(offer->session.finish(acc->reply.as_span()).has_value());
    CHECK(offer->session.epoch() == 0);
    CHECK(acc->session.epoch() == 0);

    // Epoch 0 traffic
    auto r0 = offer->session.send_text("epoch-0-msg");
    CHECK(r0.has_value());
    auto d0 = acc->session.receive(r0->as_span());
    CHECK(d0.has_value() && d0->to_string() == "epoch-0-msg");

    // Ratchet to Epoch 1 with fresh ML-KEM-1024 encapsulation
    auto rekey1 = offer->session.rekey_initiate(server_kp->public_key);
    CHECK(rekey1.has_value());
    CHECK(offer->session.epoch() == 1);
    CHECK(acc->session.rekey_accept(server_kp->secret_key.as_span(), rekey1->as_span()).has_value());
    CHECK(acc->session.epoch() == 1);

    // Epoch 0 record must be rejected in Epoch 1
    CHECK_MESSAGE(!acc->session.receive(r0->as_span()).has_value(),
                  "old epoch-0 record must be rejected after PQ rekey");

    // Epoch 1 bidirectional traffic
    auto r1 = offer->session.send_text("epoch-1-client");
    CHECK(r1.has_value());
    auto d1 = acc->session.receive(r1->as_span());
    CHECK(d1.has_value() && d1->to_string() == "epoch-1-client");

    auto s1 = acc->session.send_text("epoch-1-server");
    CHECK(s1.has_value());
    auto ds1 = offer->session.receive(s1->as_span());
    CHECK(ds1.has_value() && ds1->to_string() == "epoch-1-server");

    // Ratchet again to Epoch 2
    auto rekey2 = offer->session.rekey_initiate(server_kp->public_key);
    CHECK(rekey2.has_value());
    CHECK(acc->session.rekey_accept(server_kp->secret_key.as_span(), rekey2->as_span()).has_value());
    CHECK(offer->session.epoch() == 2 && acc->session.epoch() == 2);

    auto r2 = offer->session.send_text("epoch-2-healed");
    CHECK(r2.has_value());
    auto d2 = acc->session.receive(r2->as_span());
    CHECK(d2.has_value() && d2->to_string() == "epoch-2-healed");
}

} // namespace

int main() {
    test_rfc7748_vectors();
    test_hybrid_kem_and_envelope();
    test_session_pq_rekey();
    return lzrc::test::summary("test_hybrid_rekey");
}
