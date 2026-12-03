#include "test.h"

#include <span>
#include <string>

#include "lzrc/envelope.hpp"
#include "lzrc/mlkem1024.hpp"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> bytes(string_view value) {
    return span<const byte>(reinterpret_cast<const byte*>(value.data()), value.size());
}

void test_round_trip() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    const span<const byte> public_key(pair->public_key.data(), pair->public_key.size());

    for (const string& message : {string{}, string{"x"}, string(4096, 'a')}) {
        auto sealed = seal_envelope(public_key, bytes(message), bytes("context"));
        CHECK(sealed.has_value());
        if (!sealed) {
            continue;
        }
        auto opened = open_envelope(pair->secret_key.as_span(), sealed->as_span(), bytes("context"));
        CHECK(opened.has_value());
        if (opened) {
            CHECK(opened->to_string() == message);
        }
    }
}

void test_rejects_wrong_context() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    auto sealed = seal_text(span<const byte>(pair->public_key.data(), pair->public_key.size()),
                            "classified", "release-a");
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    auto wrong = open_text(pair->secret_key.as_span(), sealed->as_span(), "release-b");
    CHECK(!wrong.has_value());
    if (!wrong) {
        CHECK(wrong.error().code() == ErrorCode::authentication_failed);
    }
}

void test_rejects_tampering() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    auto sealed = seal_text(span<const byte>(pair->public_key.data(), pair->public_key.size()), "payload");
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }

    SecureVector tampered(sealed->as_span());
    tampered.data()[tampered.size() - 1] ^= byte{0x40};
    auto opened = open_text(pair->secret_key.as_span(), tampered.as_span());
    CHECK(!opened.has_value());

    SecureVector truncated(sealed->as_span());
    truncated.resize(truncated.size() - 8);
    auto short_open = open_text(pair->secret_key.as_span(), truncated.as_span());
    CHECK(!short_open.has_value());
    if (!short_open) {
        CHECK(short_open.error().code() == ErrorCode::malformed_envelope);
    }
}

void test_rejects_wrong_key() {
    auto recipient = mlkem1024_generate();
    auto stranger = mlkem1024_generate();
    CHECK(recipient.has_value() && stranger.has_value());
    if (!recipient || !stranger) {
        return;
    }
    auto sealed = seal_text(span<const byte>(recipient->public_key.data(), recipient->public_key.size()),
                            "for the recipient");
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    auto opened = open_text(stranger->secret_key.as_span(), sealed->as_span());
    CHECK(!opened.has_value());
}

void test_rejects_bad_public_key() {
    MlKemPublicKey invalid{};
    // 0x0fff is 4095, which is not a canonical ML-KEM coefficient.
    invalid[0] = byte{0xff};
    invalid[1] = byte{0x0f};
    CHECK(!seal_text(span<const byte>(invalid.data(), invalid.size()), "x").has_value());
}

} // namespace

int main() {
    test_round_trip();
    test_rejects_wrong_context();
    test_rejects_tampering();
    test_rejects_wrong_key();
    test_rejects_bad_public_key();
    return lzrc::test::summary("test_envelope");
}
