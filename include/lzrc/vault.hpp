#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lzrc/error.hpp"
#include "lzrc/license.hpp"
#include "lzrc/binary_envelope.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

// Named binary asset stored inside a post-quantum encrypted vault (.lzvault).
// Intended for proprietary AI model weights, shaders, plugins, or configuration
// bundles that should be decrypted directly into zeroizing RAM without writing
// plaintext to disk.
struct VaultEntry {
    string name{};
    SecureVector data{};
};

struct VaultEntryInfo {
    string name{};
    uint64_t size{0};
};

// Packs and seals multiple named assets into one authenticated ML-KEM-1024 +
// chunked ChaCha20-Poly1305 vault container.
[[nodiscard]] Result<SecureVector> seal_vault(span<const byte> recipient_public_key,
                                              span<const VaultEntry> entries,
                                              string_view label = {},
                                              size_t chunk_size = binary_envelope_default_chunk_bytes);

// Lists the names and plaintext sizes of all assets in a sealed vault.
[[nodiscard]] Result<vector<VaultEntryInfo>> list_vault(span<const byte> recipient_secret_key,
                                                        span<const byte> sealed_vault,
                                                        string_view label = {});

// Unseals a single named asset directly into a zeroizing SecureVector.
[[nodiscard]] Result<SecureVector> open_vault_entry(span<const byte> recipient_secret_key,
                                                    span<const byte> sealed_vault,
                                                    string_view entry_name,
                                                    string_view label = {});

// Verifies a device-bound, time-checked PQ license first and only unseals the
// requested asset into memory if the license and feature flags are valid.
[[nodiscard]] Result<SecureVector> open_licensed_vault_entry(
    span<const byte> recipient_secret_key,
    span<const byte> sealed_vault,
    string_view entry_name,
    span<const byte> license_token,
    string_view expected_product_id,
    string_view device_id = {},
    uint64_t now_unix = 0,
    uint64_t required_features = 0,
    string_view label = {});

} // namespace lzrc
