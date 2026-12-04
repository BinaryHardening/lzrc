#include "test.h"

#include <span>
#include <sstream>
#include <string>

#include "lzrc/mlkem1024.hpp"
#include "lzrc/binary_envelope.hpp"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> bytes(string_view value) {
    return span<const byte>(reinterpret_cast<const byte*>(value.data()), value.size());
}

void test_round_trip_sizes() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    const span<const byte> public_key(pair->public_key.data(), pair->public_key.size());
    const span<const byte> secret_key = pair->secret_key.as_span();

    for (size_t size : {size_t{0}, size_t{1}, size_t{1023}, size_t{1024}, size_t{1025}, size_t{4096}, size_t{200000}}) {
        SecureVector plaintext(size);
        for (size_t index = 0; index < size; ++index) {
            plaintext.data()[index] = static_cast<byte>((index * 31U + 7U) & 0xffU);
        }
        auto sealed = seal_binary_envelope(public_key, plaintext.as_span(), bytes("artifact"));
        CHECK(sealed.has_value());
        if (!sealed) {
            continue;
        }
        auto opened = open_binary_envelope(secret_key, sealed->as_span(), bytes("artifact"));
        CHECK(opened.has_value());
        if (opened) {
            CHECK(opened->size() == plaintext.size());
            CHECK(opened->size() == 0 || memcmp(opened->data(), plaintext.data(), plaintext.size()) == 0);
        }
    }
}

void test_rejects_chunk_tampering() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    const span<const byte> public_key(pair->public_key.data(), pair->public_key.size());
    string message(5000, 'z');
    auto sealed = seal_binary_envelope(public_key, bytes(message));
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }

    SecureVector tampered(sealed->as_span());
    tampered.data()[tampered.size() / 2] ^= byte{0x80};
    CHECK(!open_binary_envelope(pair->secret_key.as_span(), tampered.as_span()).has_value());
}

void test_rejects_truncation() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    string message(3000, 'q');
    auto sealed = seal_binary_envelope(span<const byte>(pair->public_key.data(), pair->public_key.size()), bytes(message));
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    SecureVector truncated(sealed->as_span());
    truncated.resize(truncated.size() - 20);
    CHECK(!open_binary_envelope(pair->secret_key.as_span(), truncated.as_span()).has_value());
}

void test_stream_round_trip() {
    auto pair = mlkem1024_generate();
    CHECK(pair.has_value());
    if (!pair) {
        return;
    }
    string message(70000, 's');
    for (size_t index = 0; index < message.size(); ++index) {
        message[index] = static_cast<char>('a' + (index % 26));
    }

    istringstream plaintext_stream(message);
    ostringstream sealed_stream;
    auto sealed = seal_stream(span<const byte>(pair->public_key.data(), pair->public_key.size()),
                              plaintext_stream,
                              sealed_stream,
                              {},
                              4096,
                              message.size());
    CHECK(sealed.has_value());

    istringstream sealed_input(sealed_stream.str());
    ostringstream opened_stream;
    auto opened = open_stream(pair->secret_key.as_span(), sealed_input, opened_stream);
    CHECK(opened.has_value());
    CHECK(opened_stream.str() == message);

    istringstream empty_input;
    ostringstream empty_sealed;
    auto empty = seal_stream(span<const byte>(pair->public_key.data(), pair->public_key.size()),
                             empty_input,
                             empty_sealed);
    CHECK(empty.has_value());
    istringstream empty_sealed_input(empty_sealed.str());
    ostringstream empty_output;
    CHECK(open_stream(pair->secret_key.as_span(), empty_sealed_input, empty_output).has_value());
    CHECK(empty_output.str().empty());
}

} // namespace

int main() {
    test_round_trip_sizes();
    test_rejects_chunk_tampering();
    test_rejects_truncation();
    test_stream_round_trip();
    return lzrc::test::summary("test_binary_envelope");
}
