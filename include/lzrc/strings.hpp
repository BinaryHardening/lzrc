#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

#include "lzrc/envelope.hpp"
#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

// A protected string is a string literal that was sealed at build time with a
// recipient ML-KEM-1024 public key. The sealed blob can live in a binary
// without exposing the plaintext to static analysis. Opening it requires the
// matching secret key, which should be supplied at runtime by a licence
// service, a hardware-backed store, or an operator-controlled channel.
//
// The format is identical to seal_text() so the CLI and the library can
// produce blobs that each other can open.
[[nodiscard]] Result<SecureVector> protect_string(span<const byte> recipient_public_key,
                                                  string_view text,
                                                  string_view label = {});

[[nodiscard]] Result<SecureVector> unprotect_string(span<const byte> recipient_secret_key,
                                                    span<const byte> sealed_string,
                                                    string_view label = {});

// Emits a C++ source fragment that defines an array holding the sealed blob.
// The identifier must be a valid C++ identifier.
[[nodiscard]] Result<string> protect_string_as_cpp_source(span<const byte> recipient_public_key,
                                                          string_view text,
                                                          string_view identifier,
                                                          string_view label = {});

class ProtectedString {
public:
    ProtectedString() = default;

    explicit ProtectedString(SecureVector sealed) : sealed_(move(sealed)) {}

    [[nodiscard]] static Result<ProtectedString> from_hex(string_view hex_blob);

    [[nodiscard]] const SecureVector& sealed() const noexcept { return sealed_; }

    [[nodiscard]] Result<string> open(span<const byte> recipient_secret_key,
                                      string_view label = {}) const;

private:
    SecureVector sealed_{};
};

} // namespace lzrc
