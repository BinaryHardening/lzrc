#include "test.h"

#include <span>
#include <string>

#include "lzrc/base64.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/strings.hpp"

using namespace lzrc;
using namespace std;

namespace {

void test_protect_and_open() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    const span<const byte> public_key(keys->public_key.data(), keys->public_key.size());
    const string secret = "internal-api-endpoint=https://example.invalid/v2";

    auto sealed = protect_string(public_key, secret, "config-v3");
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    auto opened = unprotect_string(keys->secret_key.as_span(), sealed->as_span(), "config-v3");
    CHECK(opened.has_value());
    if (opened) {
        CHECK(opened->to_string() == secret);
    }

    auto wrong_label = unprotect_string(keys->secret_key.as_span(), sealed->as_span(), "config-v2");
    CHECK(!wrong_label.has_value());
}

void test_cpp_source_generation() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    auto source = protect_string_as_cpp_source(
        span<const byte>(keys->public_key.data(), keys->public_key.size()),
        "licence-check-secret",
        "kLicenceBlob",
        "licence");
    CHECK(source.has_value());
    if (!source) {
        return;
    }
    CHECK(source->find("kLicenceBlob") != string::npos);
    CHECK(source->find("0x") != string::npos);
    CHECK(source->find("sizeof(kLicenceBlob)") != string::npos);

    auto invalid = protect_string_as_cpp_source(
        span<const byte>(keys->public_key.data(), keys->public_key.size()),
        "x",
        "not a name");
    CHECK(!invalid.has_value());
}

void test_hex_loader() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    const span<const byte> public_key(keys->public_key.data(), keys->public_key.size());
    auto sealed = protect_string(public_key, "value");
    CHECK(sealed.has_value());
    if (!sealed) {
        return;
    }
    const string encoded = hex_encode(sealed->as_span());
    auto loaded = ProtectedString::from_hex(encoded);
    CHECK(loaded.has_value());
    if (!loaded) {
        return;
    }
    auto opened = loaded->open(keys->secret_key.as_span());
    CHECK(opened.has_value());
    if (opened) {
        CHECK(*opened == "value");
    }
}

} // namespace

int main() {
    test_protect_and_open();
    test_cpp_source_generation();
    test_hex_loader();
    return lzrc::test::summary("test_strings");
}
