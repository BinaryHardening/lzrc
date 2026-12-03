#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace lzrc {

using namespace std;

enum class ErrorCode {
    invalid_argument = 1,
    invalid_key,
    invalid_ciphertext,
    authentication_failed,
    malformed_envelope,
    unsupported_version,
    random_failure,
    io_error,
    internal_error,
};

class Error {
public:
    Error() = default;
    Error(ErrorCode code, string message)
        : code_(code), message_(move(message)) {}

    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
    [[nodiscard]] const string& message() const noexcept { return message_; }

private:
    ErrorCode code_{ErrorCode::internal_error};
    string message_{};
};

template <class T>
using Result = expected<T, Error>;

[[nodiscard]] inline string_view error_code_name(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::invalid_argument: return "invalid_argument";
    case ErrorCode::invalid_key: return "invalid_key";
    case ErrorCode::invalid_ciphertext: return "invalid_ciphertext";
    case ErrorCode::authentication_failed: return "authentication_failed";
    case ErrorCode::malformed_envelope: return "malformed_envelope";
    case ErrorCode::unsupported_version: return "unsupported_version";
    case ErrorCode::random_failure: return "random_failure";
    case ErrorCode::io_error: return "io_error";
    case ErrorCode::internal_error: return "internal_error";
    }
    return "unknown";
}

} // namespace lzrc
