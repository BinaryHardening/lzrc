#include "test.h"

#include <array>
#include <cstring>
#include <string>

#include "lzrc/lzrc.h"

using namespace std;

namespace {

void test_keygen_and_fingerprint() {
    array<uint8_t, LZRC_PUBLIC_KEY_BYTES> public_key{};
    array<uint8_t, LZRC_SECRET_KEY_BYTES> secret_key{};
    lzrc_error error{};
    CHECK(lzrc_keypair_generate(public_key.data(), secret_key.data(), &error) == 0);
    CHECK(lzrc_public_key_validate(public_key.data()) == 1);
    CHECK(lzrc_secret_key_validate(secret_key.data()) == 1);

    array<uint8_t, 32> fingerprint{};
    CHECK(lzrc_public_key_fingerprint(public_key.data(), fingerprint.data(), &error) == 0);
    bool nonzero = false;
    for (uint8_t value : fingerprint) {
        nonzero = nonzero || value != 0;
    }
    CHECK(nonzero);
}

void test_envelope_round_trip() {
    array<uint8_t, LZRC_PUBLIC_KEY_BYTES> public_key{};
    array<uint8_t, LZRC_SECRET_KEY_BYTES> secret_key{};
    lzrc_error error{};
    CHECK(lzrc_keypair_generate(public_key.data(), secret_key.data(), &error) == 0);

    const string message = "cross-language envelope";
    lzrc_buffer sealed{};
    CHECK(lzrc_seal_envelope(public_key.data(),
                             reinterpret_cast<const uint8_t*>(message.data()),
                             message.size(),
                             reinterpret_cast<const uint8_t*>("aad"),
                             3,
                             &sealed,
                             &error) == 0);
    CHECK(sealed.len > message.size());

    lzrc_buffer opened{};
    CHECK(lzrc_open_envelope(secret_key.data(),
                             sealed.data,
                             sealed.len,
                             reinterpret_cast<const uint8_t*>("aad"),
                             3,
                             &opened,
                             &error) == 0);
    CHECK(opened.len == message.size());
    CHECK(opened.len == 0 || memcmp(opened.data, message.data(), message.size()) == 0);

    lzrc_buffer rejected{};
    CHECK(lzrc_open_envelope(secret_key.data(),
                             sealed.data,
                             sealed.len,
                             reinterpret_cast<const uint8_t*>("bad"),
                             3,
                             &rejected,
                             &error) != 0);
    CHECK(rejected.data == nullptr);

    lzrc_buffer_free(sealed);
    lzrc_buffer_free(opened);
}

void test_session() {
    array<uint8_t, LZRC_PUBLIC_KEY_BYTES> public_key{};
    array<uint8_t, LZRC_SECRET_KEY_BYTES> secret_key{};
    lzrc_error error{};
    CHECK(lzrc_keypair_generate(public_key.data(), secret_key.data(), &error) == 0);

    lzrc_buffer hello{};
    lzrc_session* initiator = nullptr;
    CHECK(lzrc_session_initiate(public_key.data(), &hello, &initiator, &error) == 0);
    CHECK(initiator != nullptr);

    lzrc_buffer reply{};
    lzrc_session* responder = nullptr;
    CHECK(lzrc_session_accept(secret_key.data(), hello.data, hello.len, &reply, &responder, &error) == 0);
    CHECK(responder != nullptr);
    CHECK(lzrc_session_finish(initiator, reply.data, reply.len, &error) == 0);

    const string message = "record from initiator";
    lzrc_buffer record{};
    CHECK(lzrc_session_send(initiator,
                            reinterpret_cast<const uint8_t*>(message.data()),
                            message.size(),
                            &record,
                            &error) == 0);
    lzrc_buffer plaintext{};
    CHECK(lzrc_session_receive(responder, record.data, record.len, &plaintext, &error) == 0);
    CHECK(plaintext.len == message.size());
    CHECK(plaintext.len == 0 || memcmp(plaintext.data, message.data(), message.size()) == 0);

    lzrc_buffer replay{};
    CHECK(lzrc_session_receive(responder, record.data, record.len, &replay, &error) != 0);
    CHECK(replay.data == nullptr);

    lzrc_buffer_free(hello);
    lzrc_buffer_free(reply);
    lzrc_buffer_free(record);
    lzrc_buffer_free(plaintext);
    lzrc_session_free(initiator);
    lzrc_session_free(responder);
}

void test_encoding() {
    const string text = "hello";
    lzrc_buffer encoded{};
    lzrc_error error{};
    CHECK(lzrc_base64_encode(reinterpret_cast<const uint8_t*>(text.data()), text.size(), &encoded, &error) == 0);
    CHECK(encoded.len == 8);

    lzrc_buffer decoded{};
    CHECK(lzrc_base64_decode(reinterpret_cast<const char*>(encoded.data), encoded.len, &decoded, &error) == 0);
    CHECK(decoded.len == text.size());
    CHECK(decoded.len == 0 || memcmp(decoded.data, text.data(), text.size()) == 0);

    lzrc_buffer hex{};
    CHECK(lzrc_hex_encode(reinterpret_cast<const uint8_t*>(text.data()), text.size(), &hex, &error) == 0);
    CHECK(hex.len == 10);

    lzrc_buffer_free(encoded);
    lzrc_buffer_free(decoded);
    lzrc_buffer_free(hex);
}

void test_protected_code_image_c_abi() {
    array<uint8_t, LZRC_PUBLIC_KEY_BYTES> public_key{};
    array<uint8_t, LZRC_SECRET_KEY_BYTES> secret_key{};
    lzrc_error error{};
    CHECK(lzrc_keypair_generate(public_key.data(), secret_key.data(), &error) == 0);

    const string image = "\x90\x90\xC3-capi-protected_code_image";
    const char* claim_keys[] = {"domain", "host"};
    const char* claim_values[] = {"lab.corp.internal", "app-01"};

    lzrc_buffer sealed{};
    CHECK(lzrc_seal_protected_code_image(public_key.data(),
                              reinterpret_cast<const uint8_t*>(image.data()),
                              image.size(),
                              LZRC_PROTECTED_CODE_IMAGE_FLAG_ENV_BOUND,
                              1000,
                              2000,
                              "ENG-CAPI-01",
                              claim_keys,
                              claim_values,
                              2,
                              &sealed,
                              &error) == 0);
    CHECK(sealed.len != 0);

    lzrc_buffer opened{};
    CHECK(lzrc_open_protected_code_image(secret_key.data(),
                              sealed.data,
                              sealed.len,
                              LZRC_PROTECTED_CODE_IMAGE_FLAG_ENV_BOUND,
                              1500,
                              "ENG-CAPI-01",
                              claim_keys,
                              claim_values,
                              2,
                              &opened,
                              &error) == 0);
    CHECK(opened.len == image.size());
    CHECK(opened.len == 0 || memcmp(opened.data, image.data(), image.size()) == 0);

    // Wrong environmental claim is rejected and leaves no output buffer.
    claim_values[1] = "app-02";
    lzrc_buffer denied{};
    CHECK(lzrc_open_protected_code_image(secret_key.data(),
                              sealed.data,
                              sealed.len,
                              LZRC_PROTECTED_CODE_IMAGE_FLAG_ENV_BOUND,
                              1500,
                              "ENG-CAPI-01",
                              claim_keys,
                              claim_values,
                              2,
                              &denied,
                              &error) != 0);
    CHECK(denied.data == nullptr);
    CHECK(error.code != 0);
    claim_values[1] = "app-01";

    // Invalid argument combinations are rejected.
    lzrc_buffer invalid{};
    CHECK(lzrc_seal_protected_code_image(public_key.data(),
                              nullptr,
                              0,
                              0,
                              0,
                              0,
                              nullptr,
                              nullptr,
                              nullptr,
                              0,
                              &invalid,
                              &error) != 0);

    lzrc_buffer_free(sealed);
    lzrc_buffer_free(opened);
}

void test_invalid_arguments() {
    lzrc_error error{};
    lzrc_buffer output{};
    CHECK(lzrc_seal_envelope(nullptr, nullptr, 0, nullptr, 0, &output, &error) != 0);
    CHECK(error.code != 0);
    CHECK(lzrc_public_key_validate(nullptr) == 0);
}

} // namespace

int main() {
    test_keygen_and_fingerprint();
    test_envelope_round_trip();
    test_session();
    test_encoding();
    test_protected_code_image_c_abi();
    test_invalid_arguments();
    return lzrc::test::summary("test_capi");
}
