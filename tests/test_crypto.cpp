#include "test.h"

#include <array>
#include <string>
#include <string_view>

#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"

using namespace lzrc;
using namespace std;

namespace {

string text(const SecureVector& buffer) {
    return string(reinterpret_cast<const char*>(buffer.data()), buffer.size());
}

void test_sha256() {
    const Digest256 empty = sha256(string_view{});
    CHECK(hex_encode(span<const byte>(empty.data(), empty.size())) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    const Digest256 abc = sha256(string_view{"abc"});
    CHECK(hex_encode(span<const byte>(abc.data(), abc.size())) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const Digest256 long_message = sha256(string_view{
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"});
    CHECK(hex_encode(span<const byte>(long_message.data(), long_message.size())) ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

void test_hmac() {
    // RFC 4231 test case 2.
    const string key = "Jefe";
    const string data = "what do ya want for nothing?";
    const Digest256 tag = hmac_sha256(span<const byte>(reinterpret_cast<const byte*>(key.data()), key.size()),
                                      span<const byte>(reinterpret_cast<const byte*>(data.data()), data.size()));
    CHECK(hex_encode(span<const byte>(tag.data(), tag.size())) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

void test_hkdf() {
    // RFC 5869 test case 1.
    const auto decode = [](string_view value) {
        auto result = hex_decode(value);
        return result.value();
    };
    const SecureVector ikm = decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const SecureVector salt = decode("000102030405060708090a0b0c");
    const SecureVector info = decode("f0f1f2f3f4f5f6f7f8f9");
    const SecureVector output = hkdf_sha256(ikm.as_span(), salt.as_span(), info.as_span(), 42);
    CHECK(hex_encode(output.as_span()) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

void test_chacha20_poly1305() {
    // RFC 8439 section 2.8.2, the first test vector.
    auto key = hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto nonce = hex_decode("070000004041424344454647");
    auto aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
    const string plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";

    auto sealed = aead_seal(key->as_span(),
                            nonce->as_span(),
                            aad->as_span(),
                            span<const byte>(reinterpret_cast<const byte*>(plaintext.data()), plaintext.size()));
    CHECK(sealed.has_value());
    if (sealed) {
        const string expected_ciphertext =
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116";
        const string expected_tag = "1ae10b594f09e26a7e902ecbd0600691";
        CHECK(hex_encode(sealed->as_span()) == expected_ciphertext + expected_tag);

        auto opened = aead_open(key->as_span(), nonce->as_span(), aad->as_span(), sealed->as_span());
        CHECK(opened.has_value());
        if (opened) {
            CHECK(text(*opened) == plaintext);
        }
    }
}

void test_aead_rejects_tampering() {
    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    CHECK(key.has_value() && nonce.has_value());
    if (!key || !nonce) {
        return;
    }
    const string message = "authenticated";
    auto sealed = aead_seal(key->as_span(), nonce->as_span(), {}, 
                            span<const byte>(reinterpret_cast<const byte*>(message.data()), message.size()));
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    sealed->data()[0] ^= byte{0x01};
    auto opened = aead_open(key->as_span(), nonce->as_span(), {}, sealed->as_span());
    CHECK(!opened.has_value());
    if (!opened) {
        CHECK(opened.error().code() == ErrorCode::authentication_failed);
    }
}

void test_base64() {
    const string input = "lzrc-mlkem protection layer";
    const string encoded = base64_encode(span<const byte>(
        reinterpret_cast<const byte*>(input.data()), input.size()));
    auto decoded = base64_decode(encoded);
    CHECK(decoded.has_value());
    if (decoded) {
        CHECK(text(*decoded) == input);
    }
    CHECK(!base64_decode("!!!!").has_value());
}

} // namespace

int main() {
    test_sha256();
    test_hmac();
    test_hkdf();
    test_chacha20_poly1305();
    test_aead_rejects_tampering();
    test_base64();
    return lzrc::test::summary("test_crypto");
}
