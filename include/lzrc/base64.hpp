#pragma once

#include <span>
#include <string>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

[[nodiscard]] string base64_encode(span<const byte> input);
[[nodiscard]] Result<SecureVector> base64_decode(string_view input);
[[nodiscard]] string hex_encode(span<const byte> input);
[[nodiscard]] Result<SecureVector> hex_decode(string_view input);

} // namespace lzrc
