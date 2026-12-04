#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <istream>
#include <ostream>
#include <span>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t binary_envelope_header_bytes = 40;
inline constexpr size_t binary_envelope_chunk_header_bytes = 12;
inline constexpr size_t binary_envelope_default_chunk_bytes = 1024 * 1024;
inline constexpr size_t binary_envelope_max_chunk_bytes = 16 * 1024 * 1024;

[[nodiscard]] Result<SecureVector> seal_binary_envelope(span<const byte> recipient_public_key,
                                                 span<const byte> plaintext,
                                                 span<const byte> associated_data = {},
                                                 size_t chunk_size = binary_envelope_default_chunk_bytes);

[[nodiscard]] Result<SecureVector> open_binary_envelope(span<const byte> recipient_secret_key,
                                                 span<const byte> sealed_binary_envelope,
                                                 span<const byte> associated_data = {});

[[nodiscard]] Result<void> seal_stream(span<const byte> recipient_public_key,
                                       istream& input,
                                       ostream& output,
                                       span<const byte> associated_data = {},
                                       size_t chunk_size = binary_envelope_default_chunk_bytes,
                                       uint64_t plaintext_length = UINT64_MAX);

[[nodiscard]] Result<void> open_stream(span<const byte> recipient_secret_key,
                                       istream& input,
                                       ostream& output,
                                       span<const byte> associated_data = {});

[[nodiscard]] Result<void> seal_file(span<const byte> recipient_public_key,
                                     const filesystem::path& input_path,
                                     const filesystem::path& output_path,
                                     span<const byte> associated_data = {},
                                     size_t chunk_size = binary_envelope_default_chunk_bytes);

[[nodiscard]] Result<void> open_file(span<const byte> recipient_secret_key,
                                     const filesystem::path& input_path,
                                     const filesystem::path& output_path,
                                     span<const byte> associated_data = {});

} // namespace lzrc
