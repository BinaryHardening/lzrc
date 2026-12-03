#pragma once

#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

#include "lzrc/secure.hpp"

namespace lzrc::detail {

using namespace std;

inline void put_u32(byte* output, uint32_t value) noexcept {
    output[0] = static_cast<byte>(value & 0xffU);
    output[1] = static_cast<byte>((value >> 8) & 0xffU);
    output[2] = static_cast<byte>((value >> 16) & 0xffU);
    output[3] = static_cast<byte>((value >> 24) & 0xffU);
}

inline void put_u64(byte* output, uint64_t value) noexcept {
    for (unsigned index = 0; index < 8; ++index) {
        output[index] = static_cast<byte>((value >> (index * 8U)) & 0xffU);
    }
}

inline uint32_t get_u32(const byte* input) noexcept {
    return static_cast<uint32_t>(input[0]) |
           (static_cast<uint32_t>(input[1]) << 8) |
           (static_cast<uint32_t>(input[2]) << 16) |
           (static_cast<uint32_t>(input[3]) << 24);
}

inline uint64_t get_u64(const byte* input) noexcept {
    uint64_t value = 0;
    for (unsigned index = 0; index < 8; ++index) {
        value |= static_cast<uint64_t>(input[index]) << (index * 8U);
    }
    return value;
}

inline void put_magic(byte* output, string_view magic) noexcept {
    memcpy(output, magic.data(), magic.size());
}

inline bool has_magic(span<const byte> input, string_view magic) noexcept {
    return input.size() >= magic.size() &&
           memcmp(input.data(), magic.data(), magic.size()) == 0;
}

} // namespace lzrc::detail
