#include "lzrc/base64.hpp"

#include <array>
#include <cstdint>

namespace lzrc {

using namespace std;

namespace {

constexpr char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_value(char input) noexcept {
    if (input >= 'A' && input <= 'Z') return input - 'A';
    if (input >= 'a' && input <= 'z') return input - 'a' + 26;
    if (input >= '0' && input <= '9') return input - '0' + 52;
    if (input == '+') return 62;
    if (input == '/') return 63;
    return -1;
}

int hex_value(char input) noexcept {
    if (input >= '0' && input <= '9') return input - '0';
    if (input >= 'a' && input <= 'f') return input - 'a' + 10;
    if (input >= 'A' && input <= 'F') return input - 'A' + 10;
    return -1;
}

} // namespace

string base64_encode(span<const byte> input) {
    string output;
    output.reserve(((input.size() + 2) / 3) * 4);
    size_t offset = 0;
    while (offset + 3 <= input.size()) {
        const uint32_t value = (static_cast<uint32_t>(input[offset]) << 16) |
                               (static_cast<uint32_t>(input[offset + 1]) << 8) |
                               static_cast<uint32_t>(input[offset + 2]);
        output.push_back(base64_alphabet[(value >> 18) & 0x3fU]);
        output.push_back(base64_alphabet[(value >> 12) & 0x3fU]);
        output.push_back(base64_alphabet[(value >> 6) & 0x3fU]);
        output.push_back(base64_alphabet[value & 0x3fU]);
        offset += 3;
    }
    const size_t remaining = input.size() - offset;
    if (remaining == 1) {
        const uint32_t value = static_cast<uint32_t>(input[offset]) << 16;
        output.push_back(base64_alphabet[(value >> 18) & 0x3fU]);
        output.push_back(base64_alphabet[(value >> 12) & 0x3fU]);
        output.push_back('=');
        output.push_back('=');
    } else if (remaining == 2) {
        const uint32_t value = (static_cast<uint32_t>(input[offset]) << 16) |
                               (static_cast<uint32_t>(input[offset + 1]) << 8);
        output.push_back(base64_alphabet[(value >> 18) & 0x3fU]);
        output.push_back(base64_alphabet[(value >> 12) & 0x3fU]);
        output.push_back(base64_alphabet[(value >> 6) & 0x3fU]);
        output.push_back('=');
    }
    return output;
}

Result<SecureVector> base64_decode(string_view input) {
    size_t effective_length = input.size();
    while (effective_length > 0 && (input[effective_length - 1] == '\n' || input[effective_length - 1] == '\r' ||
                                    input[effective_length - 1] == ' ' || input[effective_length - 1] == '\t')) {
        --effective_length;
    }

    size_t padding = 0;
    if (effective_length > 0 && input[effective_length - 1] == '=') {
        ++padding;
        --effective_length;
    }
    if (effective_length > 0 && input[effective_length - 1] == '=') {
        ++padding;
        --effective_length;
    }
    if (padding > 2) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid base64 padding"));
    }
    if (effective_length % 4 == 1) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid base64 length"));
    }

    SecureVector output((effective_length / 4) * 3 + (effective_length % 4 == 2 ? 1 : 0) +
                        (effective_length % 4 == 3 ? 2 : 0));
    size_t output_offset = 0;
    uint32_t accumulator = 0;
    unsigned bits = 0;
    for (size_t index = 0; index < effective_length; ++index) {
        const int value = base64_value(input[index]);
        if (value < 0) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid base64 character"));
        }
        accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (output_offset < output.size()) {
                output.data()[output_offset++] = static_cast<byte>((accumulator >> bits) & 0xffU);
            }
        }
    }
    return output;
}

string hex_encode(span<const byte> input) {
    constexpr char alphabet[] = "0123456789abcdef";
    string output;
    output.reserve(input.size() * 2);
    for (byte value : input) {
        const uint8_t byte_value = static_cast<uint8_t>(value);
        output.push_back(alphabet[byte_value >> 4]);
        output.push_back(alphabet[byte_value & 0x0fU]);
    }
    return output;
}

Result<SecureVector> hex_decode(string_view input) {
    if (input.size() % 2 != 0) {
        return unexpected(Error(ErrorCode::invalid_argument, "hex input must have an even length"));
    }
    SecureVector output(input.size() / 2);
    for (size_t index = 0; index < output.size(); ++index) {
        const int high = hex_value(input[index * 2]);
        const int low = hex_value(input[index * 2 + 1]);
        if (high < 0 || low < 0) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid hex character"));
        }
        output.data()[index] = static_cast<byte>((high << 4) | low);
    }
    return output;
}

} // namespace lzrc
