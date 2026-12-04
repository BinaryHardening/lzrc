#include "lzrc/vault.hpp"

#include <limits>
#include <set>

#include "format.hpp"
#include "lzrc/crypto.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view vault_magic = "LZRCVLT1";
constexpr uint32_t vault_format_version = 1;
constexpr size_t max_entry_name_bytes = 4096;

span<const byte> as_bytes(string_view text) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size());
}

string build_vault_aad(string_view label) {
    string aad = "lzrc.vault.v1|";
    aad += label;
    return aad;
}

void append_u32(SecureVector& out, uint32_t value) {
    byte encoded[4];
    detail::put_u32(encoded, value);
    out.append(span<const byte>(encoded, sizeof(encoded)));
}

void append_u64(SecureVector& out, uint64_t value) {
    byte encoded[8];
    detail::put_u64(encoded, value);
    out.append(span<const byte>(encoded, sizeof(encoded)));
}

struct ParsedEntry {
    string name{};
    uint64_t size{0};
    Digest256 digest{};
    size_t data_offset{0};
};

Result<vector<ParsedEntry>> parse_vault_directory(span<const byte> plaintext) {
    constexpr size_t header_bytes = 8 + 4 + 4;
    if (plaintext.size() < header_bytes || !detail::has_magic(plaintext, vault_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid vault header"));
    }

    size_t offset = vault_magic.size();
    const uint32_t version = detail::get_u32(plaintext.data() + offset);
    offset += 4;
    if (version != vault_format_version) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported vault version"));
    }

    const uint32_t count = detail::get_u32(plaintext.data() + offset);
    offset += 4;

    constexpr size_t min_entry_header_bytes = 4 + 1 + 8 + 32;
    if (count > (plaintext.size() - offset) / min_entry_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "vault entry count exceeds payload bounds"));
    }

    vector<ParsedEntry> entries;
    entries.reserve(count);

    for (uint32_t index = 0; index < count; ++index) {
        if (offset + 4 > plaintext.size()) {
            return unexpected(Error(ErrorCode::malformed_envelope, "truncated vault directory"));
        }
        const uint32_t name_len = detail::get_u32(plaintext.data() + offset);
        offset += 4;
        if (name_len == 0 || name_len > max_entry_name_bytes ||
            offset + name_len + 8 + 32 > plaintext.size()) {
            return unexpected(Error(ErrorCode::malformed_envelope, "corrupted vault directory entry"));
        }
        ParsedEntry entry;
        entry.name.assign(reinterpret_cast<const char*>(plaintext.data() + offset), name_len);
        offset += name_len;
        entry.size = detail::get_u64(plaintext.data() + offset);
        offset += 8;
        memcpy(entry.digest.data(), plaintext.data() + offset, 32);
        offset += 32;
        entries.push_back(move(entry));
    }

    size_t data_cursor = offset;
    for (auto& entry : entries) {
        if (entry.size > plaintext.size() - data_cursor) {
            return unexpected(Error(ErrorCode::malformed_envelope, "vault entry exceeds payload size"));
        }
        entry.data_offset = data_cursor;
        data_cursor += static_cast<size_t>(entry.size);
    }

    if (data_cursor != plaintext.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unexpected trailing bytes in vault"));
    }

    return entries;
}

} // namespace

Result<SecureVector> seal_vault(span<const byte> recipient_public_key,
                                span<const VaultEntry> entries,
                                string_view label,
                                size_t chunk_size) {
    if (entries.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "vault must contain at least one entry"));
    }
    if (entries.size() > numeric_limits<uint32_t>::max()) {
        return unexpected(Error(ErrorCode::invalid_argument, "too many vault entries"));
    }

    set<string_view> seen;
    for (const auto& entry : entries) {
        if (entry.name.empty() || entry.name.size() > max_entry_name_bytes) {
            return unexpected(Error(ErrorCode::invalid_argument, "invalid vault entry name"));
        }
        if (!seen.insert(entry.name).second) {
            return unexpected(Error(ErrorCode::invalid_argument, "duplicate vault entry name"));
        }
    }

    SecureVector container;
    container.append(as_bytes(vault_magic));
    append_u32(container, vault_format_version);
    append_u32(container, static_cast<uint32_t>(entries.size()));

    for (const auto& entry : entries) {
        append_u32(container, static_cast<uint32_t>(entry.name.size()));
        container.append(as_bytes(entry.name));
        append_u64(container, static_cast<uint64_t>(entry.data.size()));
        const Digest256 digest = sha256(entry.data.as_span());
        container.append(span<const byte>(digest));
    }

    for (const auto& entry : entries) {
        if (entry.data.size() != 0) {
            container.append(entry.data.as_span());
        }
    }

    const string aad = build_vault_aad(label);
    return seal_binary_envelope(recipient_public_key, container.as_span(), as_bytes(aad), chunk_size);
}

Result<vector<VaultEntryInfo>> list_vault(span<const byte> recipient_secret_key,
                                          span<const byte> sealed_vault,
                                          string_view label) {
    const string aad = build_vault_aad(label);
    auto opened = open_binary_envelope(recipient_secret_key, sealed_vault, as_bytes(aad));
    if (!opened) {
        return unexpected(opened.error());
    }

    auto parsed = parse_vault_directory(opened->as_span());
    if (!parsed) {
        return unexpected(parsed.error());
    }

    vector<VaultEntryInfo> info;
    info.reserve(parsed->size());
    for (const auto& entry : *parsed) {
        info.push_back(VaultEntryInfo{entry.name, entry.size});
    }
    return info;
}

Result<SecureVector> open_vault_entry(span<const byte> recipient_secret_key,
                                      span<const byte> sealed_vault,
                                      string_view entry_name,
                                      string_view label) {
    if (entry_name.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "entry_name must not be empty"));
    }

    const string aad = build_vault_aad(label);
    auto opened = open_binary_envelope(recipient_secret_key, sealed_vault, as_bytes(aad));
    if (!opened) {
        return unexpected(opened.error());
    }

    const span<const byte> plaintext = opened->as_span();
    auto parsed = parse_vault_directory(plaintext);
    if (!parsed) {
        return unexpected(parsed.error());
    }

    for (const auto& entry : *parsed) {
        if (entry.name == entry_name) {
            const span<const byte> slice =
                plaintext.subspan(entry.data_offset, static_cast<size_t>(entry.size));
            const Digest256 actual = sha256(slice);
            if (!constant_time_equal(span<const byte>(actual), span<const byte>(entry.digest))) {
                return unexpected(Error(ErrorCode::authentication_failed,
                                        "vault entry integrity check failed"));
            }
            return SecureVector(slice);
        }
    }

    return unexpected(Error(ErrorCode::invalid_argument, "vault entry not found"));
}

Result<SecureVector> open_licensed_vault_entry(span<const byte> recipient_secret_key,
                                               span<const byte> sealed_vault,
                                               string_view entry_name,
                                               span<const byte> license_token,
                                               string_view expected_product_id,
                                               string_view device_id,
                                               uint64_t now_unix,
                                               uint64_t required_features,
                                               string_view label) {
    auto verified = verify_license(recipient_secret_key,
                                   license_token,
                                   expected_product_id,
                                   device_id,
                                   now_unix,
                                   required_features);
    if (!verified) {
        return unexpected(verified.error());
    }
    return open_vault_entry(recipient_secret_key, sealed_vault, entry_name, label);
}

} // namespace lzrc
