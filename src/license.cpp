#include "lzrc/license.hpp"

#include <ctime>
#include <limits>
#include <string>

#include "format.hpp"
#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/envelope.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view license_magic = "LZRCLIC1";
constexpr uint32_t license_format_version = 1;
constexpr size_t max_field_bytes = 64 * 1024;

span<const byte> as_bytes(string_view text) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size());
}

string build_license_aad(string_view product_id, string_view device_id) {
    string aad = "lzrc.license.v1|";
    aad += product_id;
    aad.push_back('|');
    if (device_id.empty()) {
        aad.push_back('*');
    } else {
        const Digest256 hash = sha256(as_bytes(device_id));
        aad += hex_encode(hash);
    }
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

void append_string(SecureVector& out, string_view value) {
    append_u32(out, static_cast<uint32_t>(value.size()));
    if (!value.empty()) {
        out.append(as_bytes(value));
    }
}

bool read_string(span<const byte> data, size_t& offset, string& out) {
    if (offset + 4 > data.size()) {
        return false;
    }
    const uint32_t length = detail::get_u32(data.data() + offset);
    offset += 4;
    if (length > max_field_bytes || offset + length > data.size()) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(data.data() + offset), length);
    offset += length;
    return true;
}

uint64_t current_unix_time() noexcept {
    const time_t now = time(nullptr);
    return now > 0 ? static_cast<uint64_t>(now) : 0;
}

} // namespace

Result<SecureVector> issue_license(span<const byte> recipient_public_key, const License& license) {
    if (license.product_id.empty() || license.customer_id.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "license product_id and customer_id must not be empty"));
    }
    if (license.product_id.size() > max_field_bytes ||
        license.customer_id.size() > max_field_bytes ||
        license.device_id.size() > max_field_bytes ||
        license.metadata.size() > max_field_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "license field exceeds maximum size"));
    }
    if (license.expires_at != 0 && license.expires_at < license.not_before) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "license expires_at cannot precede not_before"));
    }

    SecureVector payload;
    payload.append(as_bytes(license_magic));
    append_u32(payload, license_format_version);
    append_u64(payload, license.issued_at);
    append_u64(payload, license.not_before);
    append_u64(payload, license.expires_at);
    append_u64(payload, license.features);

    Digest256 device_hash{};
    if (!license.device_id.empty()) {
        device_hash = sha256(as_bytes(license.device_id));
    }
    payload.append(span<const byte>(device_hash));
    append_string(payload, license.product_id);
    append_string(payload, license.customer_id);
    append_string(payload, license.metadata);

    const string aad = build_license_aad(license.product_id, license.device_id);
    return seal_envelope(recipient_public_key, payload.as_span(), as_bytes(aad));
}

Result<License> verify_license(span<const byte> recipient_secret_key,
                               span<const byte> token,
                               string_view expected_product_id,
                               string_view device_id,
                               uint64_t now_unix,
                               uint64_t required_features) {
    if (expected_product_id.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "expected_product_id must not be empty"));
    }

    const string aad = build_license_aad(expected_product_id, device_id);
    auto opened = open_envelope(recipient_secret_key, token, as_bytes(aad));
    if (!opened) {
        return unexpected(opened.error());
    }

    const span<const byte> data = opened->as_span();
    constexpr size_t fixed_header_bytes = 8 + 4 + 8 * 4 + 32;
    if (data.size() < fixed_header_bytes || !detail::has_magic(data, license_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid license header"));
    }

    size_t offset = license_magic.size();
    const uint32_t version = detail::get_u32(data.data() + offset);
    offset += 4;
    if (version != license_format_version) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported license version"));
    }

    License license;
    license.issued_at = detail::get_u64(data.data() + offset);
    offset += 8;
    license.not_before = detail::get_u64(data.data() + offset);
    offset += 8;
    license.expires_at = detail::get_u64(data.data() + offset);
    offset += 8;
    license.features = detail::get_u64(data.data() + offset);
    offset += 8;

    const span<const byte> stored_device_hash = data.subspan(offset, 32);
    offset += 32;

    if (!read_string(data, offset, license.product_id) ||
        !read_string(data, offset, license.customer_id) ||
        !read_string(data, offset, license.metadata) ||
        offset != data.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "corrupted license body"));
    }

    if (license.product_id != expected_product_id) {
        return unexpected(Error(ErrorCode::authentication_failed, "license product_id mismatch"));
    }

    Digest256 expected_device_hash{};
    if (!device_id.empty()) {
        expected_device_hash = sha256(as_bytes(device_id));
        license.device_id = string(device_id);
    }
    if (!constant_time_equal(stored_device_hash, span<const byte>(expected_device_hash))) {
        return unexpected(Error(ErrorCode::authentication_failed, "license device binding mismatch"));
    }

    const uint64_t check_time = (now_unix == 0) ? current_unix_time() : now_unix;
    if (check_time < license.not_before) {
        return unexpected(Error(ErrorCode::authentication_failed, "license is not yet valid"));
    }
    if (license.expires_at != 0 && check_time > license.expires_at) {
        return unexpected(Error(ErrorCode::authentication_failed, "license has expired"));
    }

    if ((license.features & required_features) != required_features) {
        return unexpected(Error(ErrorCode::authentication_failed, "missing required license feature"));
    }

    return license;
}

} // namespace lzrc
