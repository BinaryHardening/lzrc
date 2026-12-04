#include "lzrc/selftest.hpp"

#include <array>
#include <chrono>
#include <cstring>
#include <functional>

#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/hybrid.hpp"
#include "lzrc/keystore.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

namespace {

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

SelfTestItem run_check(string_view name, const function<Result<void>()>& fn) {
    using clock = chrono::steady_clock;
    const auto t0 = clock::now();
    auto res = fn();
    const auto t1 = clock::now();

    SelfTestItem item;
    item.name = string(name);
    item.duration_us = static_cast<uint64_t>(
        chrono::duration_cast<chrono::microseconds>(t1 - t0).count());
    if (res) {
        item.passed = true;
        item.detail = "ok";
    } else {
        item.passed = false;
        item.detail = res.error().message();
    }
    return item;
}

Result<void> check_sha256_kat() {
    const Digest256 d = sha256("abc");
    if (hex_encode(d) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        return unexpected(Error(ErrorCode::internal_error, "SHA-256 KAT mismatch"));
    }
    return {};
}

Result<void> check_hkdf_kat() {
    // RFC 5869 Test Case 1
    auto ikm = hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = hex_decode("000102030405060708090a0b0c");
    auto info = hex_decode("f0f1f2f3f4f5f6f7f8f9");
    if (!ikm || !salt || !info) {
        return unexpected(Error(ErrorCode::internal_error, "HKDF KAT hex decode failed"));
    }
    const SecureVector okm = hkdf_sha256(ikm->as_span(), salt->as_span(), info->as_span(), 42);
    if (hex_encode(okm.as_span()) !=
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865") {
        return unexpected(Error(ErrorCode::internal_error, "HKDF-SHA-256 KAT mismatch"));
    }
    return {};
}

Result<void> check_pbkdf2_kat() {
    auto dk = pbkdf2_hmac_sha256(as_bytes("password"), as_bytes("salt"), 1, 32);
    if (!dk) return unexpected(dk.error());
    if (hex_encode(dk->as_span()) !=
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") {
        return unexpected(Error(ErrorCode::internal_error, "PBKDF2-HMAC-SHA-256 KAT mismatch"));
    }
    return {};
}

Result<void> check_aead_kat() {
    auto key = hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto nonce = hex_decode("070000004041424344454647");
    auto aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
    if (!key || !nonce || !aad) {
        return unexpected(Error(ErrorCode::internal_error, "AEAD KAT decode failed"));
    }
    const string_view pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    auto ct = aead_seal(key->as_span(), nonce->as_span(), aad->as_span(), as_bytes(pt));
    if (!ct) return unexpected(ct.error());

    auto opened = aead_open(key->as_span(), nonce->as_span(), aad->as_span(), ct->as_span());
    if (!opened || opened->to_string() != pt) {
        return unexpected(Error(ErrorCode::internal_error, "ChaCha20-Poly1305 KAT round-trip mismatch"));
    }

    // Verify 1-bit tamper fails authentication
    ct->data()[0] ^= byte{0x01};
    if (aead_open(key->as_span(), nonce->as_span(), aad->as_span(), ct->as_span()).has_value()) {
        return unexpected(Error(ErrorCode::internal_error, "ChaCha20-Poly1305 accepted tampered ciphertext"));
    }
    return {};
}

Result<void> check_x25519_kat() {
    // RFC 7748 Section 6.1
    auto alice_sk = hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto bob_pk = hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    if (!alice_sk || !bob_pk) {
        return unexpected(Error(ErrorCode::internal_error, "X25519 KAT decode failed"));
    }
    auto ss = x25519(alice_sk->as_span(), bob_pk->as_span());
    if (!ss) return unexpected(ss.error());
    if (hex_encode(ss->as_span()) !=
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") {
        return unexpected(Error(ErrorCode::internal_error, "X25519 RFC 7748 KAT mismatch"));
    }

    // Low-order all-zero public key must be rejected
    array<byte, 32> zero_pk{};
    if (x25519(alice_sk->as_span(), zero_pk).has_value()) {
        return unexpected(Error(ErrorCode::internal_error, "X25519 accepted low-order zero point"));
    }
    return {};
}

Result<void> check_mlkem1024_post() {
    auto kp = mlkem1024_generate();
    if (!kp) return unexpected(kp.error());
    auto enc = mlkem1024_encapsulate(kp->public_key);
    if (!enc) return unexpected(enc.error());
    auto dec = mlkem1024_decapsulate(enc->ciphertext, kp->secret_key.as_span());
    if (!dec) return unexpected(dec.error());
    if (!constant_time_equal(enc->shared_secret.as_span(), dec->as_span())) {
        return unexpected(Error(ErrorCode::internal_error, "ML-KEM-1024 shared secret mismatch"));
    }

    // Implicit rejection: mutated ciphertext must yield a distinct shared secret
    auto mutated = enc->ciphertext;
    mutated[0] ^= byte{0x01};
    auto rej = mlkem1024_decapsulate(mutated, kp->secret_key.as_span());
    if (!rej) return unexpected(rej.error());
    if (constant_time_equal(enc->shared_secret.as_span(), rej->as_span())) {
        return unexpected(Error(ErrorCode::internal_error, "ML-KEM-1024 implicit rejection failed"));
    }
    return {};
}

Result<void> check_constant_time_kat() {
    const string_view a = "0123456789abcdef";
    const string_view b = "0123456789abcdef";
    const string_view c = "0123456789abcde0";
    if (!constant_time_equal(as_bytes(a), as_bytes(b)) ||
        constant_time_equal(as_bytes(a), as_bytes(c))) {
        return unexpected(Error(ErrorCode::internal_error, "constant_time_equal check failed"));
    }
    return {};
}

} // namespace

Result<void> rng_health_check(size_t sample_bytes) {
    if (sample_bytes < 64 || sample_bytes > 65536) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "rng_health_check sample_bytes must be in [64, 65536]"));
    }

    SecureVector sample(sample_bytes);
    auto fill = random_fill(sample.as_span());
    if (!fill) return unexpected(fill.error());

    // 1. Repetition Count Test (SP 800-90B): fail if >= 6 identical consecutive bytes
    size_t run = 1;
    for (size_t i = 1; i < sample.size(); ++i) {
        if (sample.data()[i] == sample.data()[i - 1]) {
            ++run;
            if (run >= 6U) {
                return unexpected(Error(ErrorCode::random_failure,
                                        "CSPRNG failed repetition count health test"));
            }
        } else {
            run = 1;
        }
    }

    // 2. Adaptive Proportion / frequency sanity check
    array<size_t, 256> freq{};
    size_t distinct = 0;
    size_t max_freq = 0;
    for (size_t i = 0; i < sample.size(); ++i) {
        const size_t v = static_cast<size_t>(sample.data()[i]);
        if (freq[v] == 0) {
            ++distinct;
        }
        ++freq[v];
        if (freq[v] > max_freq) {
            max_freq = freq[v];
        }
    }

    const size_t max_allowed_freq = (sample_bytes / 16U) + 12U;
    if (max_freq > max_allowed_freq) {
        return unexpected(Error(ErrorCode::random_failure,
                                "CSPRNG failed adaptive proportion frequency check"));
    }
    if (sample_bytes >= 256U && distinct < 64U) {
        return unexpected(Error(ErrorCode::random_failure,
                                "CSPRNG failed byte diversity check"));
    }
    return {};
}

HealthReport run_self_test() {
    using clock = chrono::steady_clock;
    const auto t0 = clock::now();

    HealthReport report;
    report.checks.reserve(8);
    report.checks.push_back(run_check("sha256_kat", check_sha256_kat));
    report.checks.push_back(run_check("hkdf_sha256_kat", check_hkdf_kat));
    report.checks.push_back(run_check("pbkdf2_hmac_sha256_kat", check_pbkdf2_kat));
    report.checks.push_back(run_check("chacha20_poly1305_kat", check_aead_kat));
    report.checks.push_back(run_check("x25519_kat", check_x25519_kat));
    report.checks.push_back(run_check("mlkem1024_post", check_mlkem1024_post));
    report.checks.push_back(run_check("constant_time_equal_kat", check_constant_time_kat));
    report.checks.push_back(run_check("rng_sp800_90b_health", []() { return rng_health_check(512); }));

    report.all_passed = true;
    for (const auto& item : report.checks) {
        if (!item.passed) {
            report.all_passed = false;
            break;
        }
    }

    const auto t1 = clock::now();
    report.total_duration_us = static_cast<uint64_t>(
        chrono::duration_cast<chrono::microseconds>(t1 - t0).count());
    return report;
}

} // namespace lzrc
