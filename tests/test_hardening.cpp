#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>

#include "lzrc/base64.hpp"
#include "lzrc/keystore.hpp"
#include "lzrc/memguard.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/selftest.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

void test_guarded_buffer_and_sealed_memory() {
    CHECK(!GuardedBuffer::allocate(0).has_value());
    CHECK(!GuardedBuffer::allocate(memguard_max_bytes + 1U).has_value());

    auto gb = GuardedBuffer::allocate(128);
    CHECK(gb.has_value());
    CHECK(gb->size() == 128U);
    CHECK(gb->access_mode() == PageAccess::read_write);

    const string marker = "guarded-page-secret-material";
    memcpy(gb->data(), marker.data(), marker.size());

    CHECK(gb->protect_readonly().has_value());
    CHECK(gb->access_mode() == PageAccess::read_only);
    CHECK(memcmp(gb->data(), marker.data(), marker.size()) == 0);

    CHECK(gb->protect_noaccess().has_value());
    CHECK(gb->access_mode() == PageAccess::no_access);

    CHECK(gb->protect_readwrite().has_value());
    CHECK(gb->access_mode() == PageAccess::read_write);
    CHECK(memcmp(gb->data(), marker.data(), marker.size()) == 0);

    // Move semantics preserve protection and data
    GuardedBuffer moved = move(*gb);
    CHECK(gb->empty());
    CHECK(moved.size() == 128U);
    CHECK(memcmp(moved.data(), marker.data(), marker.size()) == 0);

    // SealedMemory: keep secret encrypted in RAM at rest
    const string canary = "LZRC-RAM-CANARY-SECRET-DO-NOT-APPEAR-IN-HEAP-DUMP-2026";
    auto sealed = SealedMemory::create(as_bytes(canary));
    CHECK(sealed.has_value());
    CHECK(sealed->size() == canary.size());

    // Plaintext canary must not appear in resting ciphertext buffer
    const auto ct1 = sealed->ciphertext_view();
    const auto it = search(ct1.begin(), ct1.end(), as_bytes(canary).begin(), as_bytes(canary).end());
    CHECK(it == ct1.end());

    // Scoped access recovers exact plaintext
    bool visited = false;
    auto acc = sealed->scoped_access([&](span<const byte> pt) {
        visited = true;
        CHECK(pt.size() == canary.size());
        CHECK(memcmp(pt.data(), canary.data(), canary.size()) == 0);
    });
    CHECK(acc.has_value());
    CHECK(visited);

    // Exception safety: key is re-protected even if callback throws
    bool caught = false;
    try {
        (void)sealed->scoped_access([&](span<const byte>) {
            throw runtime_error("simulated failure inside callback");
        });
    } catch (const runtime_error&) {
        caught = true;
    }
    CHECK(caught);

    // Key rotation changes resting ciphertext while preserving plaintext
    SecureVector old_ct(sealed->ciphertext_view());
    CHECK(sealed->rotate_key().has_value());
    CHECK(old_ct.size() == sealed->ciphertext_view().size());
    CHECK(memcmp(old_ct.data(), sealed->ciphertext_view().data(), old_ct.size()) != 0);

    auto acc2 = sealed->scoped_access([&](span<const byte> pt) {
        CHECK(pt.size() == canary.size());
        CHECK(memcmp(pt.data(), canary.data(), canary.size()) == 0);
    });
    CHECK(acc2.has_value());
}

void test_keystore_pbkdf2_and_attacks() {
    // RFC 6070-style PBKDF2-HMAC-SHA-256 vectors
    auto v1 = pbkdf2_hmac_sha256(as_bytes("password"), as_bytes("salt"), 1, 32);
    CHECK(v1.has_value());
    CHECK(hex_encode(v1->as_span()) ==
          "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");

    auto v2 = pbkdf2_hmac_sha256(as_bytes("password"), as_bytes("salt"), 2, 32);
    CHECK(v2.has_value());
    CHECK(hex_encode(v2->as_span()) ==
          "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");

    auto v4096 = pbkdf2_hmac_sha256(as_bytes("password"), as_bytes("salt"), 4096, 32);
    CHECK(v4096.has_value());
    CHECK(hex_encode(v4096->as_span()) ==
          "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");

    // Seal a real ML-KEM-1024 secret key
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());
    const Digest256 fp = mlkem1024_fingerprint(kp->public_key);

    KeystoreParams params;
    params.kind = KeyKind::mlkem1024_secret_key;
    params.iterations = 10000U;
    params.created_at = 1760000000ULL;
    params.fingerprint = fp;
    params.label = "prod-validator-key-01";

    // Reject weak or excessive iterations
    KeystoreParams weak = params;
    weak.iterations = 100U;
    CHECK(!seal_keystore(kp->secret_key.as_span(), "correct horse battery staple", weak).has_value());

    KeystoreParams dos = params;
    dos.iterations = keystore_max_iterations + 1U;
    CHECK(!seal_keystore(kp->secret_key.as_span(), "correct horse battery staple", dos).has_value());

    auto blob = seal_keystore(kp->secret_key.as_span(), "correct horse battery staple", params);
    CHECK(blob.has_value());

    // Inspect metadata without passphrase
    auto meta = inspect_keystore(blob->as_span());
    CHECK(meta.has_value());
    CHECK(meta->kind == KeyKind::mlkem1024_secret_key);
    CHECK(meta->iterations == 10000U);
    CHECK(meta->created_at == 1760000000ULL);
    CHECK(meta->fingerprint == fp);
    CHECK(meta->label == "prod-validator-key-01");

    // Open with right passphrase and use recovered key in real ML-KEM-1024 decapsulation
    auto opened = open_keystore(blob->as_span(), "correct horse battery staple");
    CHECK(opened.has_value());
    CHECK(opened->secret.size() == mlkem1024_secret_key_bytes);
    CHECK(memcmp(opened->secret.data(), kp->secret_key.data(), mlkem1024_secret_key_bytes) == 0);

    auto enc = mlkem1024_encapsulate(kp->public_key);
    CHECK(enc.has_value());
    auto dec = mlkem1024_decapsulate(enc->ciphertext, opened->secret.as_span());
    CHECK(dec.has_value());
    CHECK(constant_time_equal(enc->shared_secret.as_span(), dec->as_span()));

    // Wrong passphrase rejected
    CHECK(!open_keystore(blob->as_span(), "wrong passphrase").has_value());

    // Tampered metadata (label byte) rejected via header AAD
    SecureVector tampered_meta(blob->as_span());
    tampered_meta.data()[103] ^= byte{0x01};
    CHECK(!open_keystore(tampered_meta.as_span(), "correct horse battery staple").has_value());

    // Tampered ciphertext rejected
    SecureVector tampered_ct(blob->as_span());
    tampered_ct.data()[tampered_ct.size() - 1] ^= byte{0x01};
    CHECK(!open_keystore(tampered_ct.as_span(), "correct horse battery staple").has_value());
}

void test_selftest_post_and_rng_health() {
    auto report = run_self_test();
    CHECK(report.all_passed);
    CHECK(report.checks.size() == 8U);
    for (const auto& c : report.checks) {
        CHECK(c.passed);
    }

    CHECK(rng_health_check(512).has_value());
    CHECK(!rng_health_check(16).has_value());
}

} // namespace

int main() {
    test_guarded_buffer_and_sealed_memory();
    test_keystore_pbkdf2_and_attacks();
    test_selftest_post_and_rng_health();
    return 0;
}
