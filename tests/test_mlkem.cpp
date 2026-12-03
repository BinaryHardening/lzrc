#include "test.h"

#include <array>
#include <cstring>
#include <span>

#include "lzrc/base64.hpp"
#include "lzrc/mlkem1024.hpp"
#include "vectors/mlkem1024_vectors.hpp"

using namespace lzrc;
using namespace std;

namespace {

template <size_t N>
bool equals_hex(const SecureArray<N>& value, const char* expected) {
    return hex_encode(value.as_span()) == expected;
}

void test_keygen_vectors() {
    for (const auto& vector : test_vectors::keygen) {
        auto seed = hex_decode(string_view{vector.d}) ;
        auto z = hex_decode(string_view{vector.z});
        CHECK(seed.has_value() && z.has_value());
        if (!seed || !z) {
            continue;
        }
        // FIPS 203 key generation consumes d and z as a 64-byte seed.
        SecureVector combined(64);
        memcpy(combined.data(), seed->data(), 32);
        memcpy(combined.data() + 32, z->data(), 32);

        auto pair = mlkem1024_from_seed(combined.as_span());
        CHECK(pair.has_value());
        if (!pair) {
            continue;
        }
        CHECK(hex_encode(span<const byte>(pair->public_key.data(), pair->public_key.size())) == vector.ek);
        CHECK(hex_encode(pair->secret_key.as_span()) == vector.dk);
    }
}

void test_encapsulation_vectors() {
    for (const auto& vector : test_vectors::encap) {
        auto public_key = hex_decode(string_view{vector.ek});
        auto coins = hex_decode(string_view{vector.m});
        CHECK(public_key.has_value() && coins.has_value());
        if (!public_key || !coins) {
            continue;
        }
        auto result = mlkem1024_encapsulate_deterministic(public_key->as_span(), coins->as_span());
        CHECK(result.has_value());
        if (!result) {
            continue;
        }
        CHECK(hex_encode(result->ciphertext) == vector.c);
        CHECK(hex_encode(result->shared_secret.as_span()) == vector.k);
    }
}

void test_decapsulation_vectors() {
    for (const auto& vector : test_vectors::decap) {
        auto secret_key = hex_decode(string_view{vector.dk});
        auto ciphertext = hex_decode(string_view{vector.c});
        CHECK(secret_key.has_value() && ciphertext.has_value());
        if (!secret_key || !ciphertext) {
            continue;
        }
        auto shared_secret = mlkem1024_decapsulate(ciphertext->as_span(), secret_key->as_span());
        CHECK(shared_secret.has_value());
        if (!shared_secret) {
            continue;
        }
        CHECK(hex_encode(shared_secret->as_span()) == vector.k);
    }
}

void test_round_trip() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    CHECK(mlkem1024_validate_public_key(span<const byte>(pair->public_key.data(), pair->public_key.size())));
    CHECK(mlkem1024_validate_secret_key(pair->secret_key.as_span()));

    auto encapsulation = mlkem1024_encapsulate(span<const byte>(pair->public_key.data(), pair->public_key.size()));
    CHECK(encapsulation.has_value());
    if (!encapsulation) {
        return;
    }
    auto shared_secret = mlkem1024_decapsulate(encapsulation->ciphertext, pair->secret_key.as_span());
    CHECK(shared_secret.has_value());
    if (shared_secret) {
        CHECK(hex_encode(shared_secret->as_span()) == hex_encode(encapsulation->shared_secret.as_span()));
    }
}

void test_rejects_invalid_keys() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    MlKemPublicKey tampered = pair->public_key;
    // Force a coefficient to q or above: 0x0fff is 4095, which is not canonical.
    tampered[0] = byte{0xff};
    tampered[1] = byte{0xff};
    CHECK(!mlkem1024_validate_public_key(span<const byte>(tampered.data(), tampered.size())));
    CHECK(!mlkem1024_encapsulate(span<const byte>(tampered.data(), tampered.size())).has_value());

    auto bad_length = span<const byte>(tampered.data(), 100);
    CHECK(!mlkem1024_validate_public_key(bad_length));
}

} // namespace

int main() {
    test_keygen_vectors();
    test_encapsulation_vectors();
    test_decapsulation_vectors();
    test_round_trip();
    test_rejects_invalid_keys();
    return lzrc::test::summary("test_mlkem");
}
