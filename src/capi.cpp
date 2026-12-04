#include "lzrc/lzrc.h"

#include <cstdlib>
#include <cstring>
#include <new>
#include <span>
#include <string_view>
#include <utility>

#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/envelope.hpp"
#include "lzrc/error.hpp"
#include "lzrc/hybrid.hpp"
#include "lzrc/license.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/binary_envelope.hpp"
#include "lzrc/session.hpp"
#include "lzrc/protected_code_image.hpp"
#include "lzrc/vault.hpp"

using namespace lzrc;
using namespace std;

struct lzrc_session {
    Session value;
};

namespace {

void set_error(lzrc_error* error, ErrorCode code, string_view message) noexcept {
    if (error == nullptr) {
        return;
    }
    error->code = static_cast<int32_t>(code);
    const size_t length = message.size() < (LZRC_ERROR_MESSAGE_BYTES - 1)
                              ? message.size()
                              : (LZRC_ERROR_MESSAGE_BYTES - 1);
    memcpy(error->message, message.data(), length);
    error->message[length] = '\0';
}

void clear_error(lzrc_error* error) noexcept {
    if (error != nullptr) {
        error->code = 0;
        error->message[0] = '\0';
    }
}

int32_t fail(lzrc_error* error, const Error& value) noexcept {
    set_error(error, value.code(), value.message());
    return value.code() == ErrorCode::invalid_argument ? -2 : -1;
}

span<const byte> view(const uint8_t* data, size_t length) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(data), length);
}

span<byte> writable(uint8_t* data, size_t length) noexcept {
    return span<byte>(reinterpret_cast<byte*>(data), length);
}

int32_t copy_out(const SecureVector& source, lzrc_buffer* output) noexcept {
    if (output == nullptr) {
        return -2;
    }
    output->data = nullptr;
    output->len = 0;
    if (source.size() == 0) {
        return 0;
    }
    auto* memory = static_cast<uint8_t*>(malloc(source.size()));
    if (memory == nullptr) {
        return -3;
    }
    memcpy(memory, source.data(), source.size());
    output->data = memory;
    output->len = source.size();
    return 0;
}

int32_t copy_out(string_view source, lzrc_buffer* output) noexcept {
    if (output == nullptr) {
        return -2;
    }
    output->data = nullptr;
    output->len = 0;
    if (source.empty()) {
        return 0;
    }
    auto* memory = static_cast<uint8_t*>(malloc(source.size()));
    if (memory == nullptr) {
        return -3;
    }
    memcpy(memory, source.data(), source.size());
    output->data = memory;
    output->len = source.size();
    return 0;
}

bool fill_protected_code_image_policy(ProtectedCodeImagePolicy& policy,
                           uint32_t flags,
                           uint64_t not_before,
                           uint64_t expires_at,
                           const char* engagement_id,
                           const char* const* claim_keys,
                           const char* const* claim_values,
                           size_t claim_count,
                           lzrc_error* error) {
    policy.flags = flags;
    policy.not_before = not_before;
    policy.expires_at = expires_at;
    if (engagement_id != nullptr) {
        policy.engagement_id = engagement_id;
    }
    if (claim_count == 0) {
        return true;
    }
    if (claim_keys == nullptr || claim_values == nullptr) {
        set_error(error, ErrorCode::invalid_argument,
                  "claim_keys and claim_values are required when claim_count is non-zero");
        return false;
    }
    policy.claims.reserve(claim_count);
    for (size_t index = 0; index < claim_count; ++index) {
        if (claim_keys[index] == nullptr || claim_values[index] == nullptr) {
            set_error(error, ErrorCode::invalid_argument,
                      "protected code image claim keys and values must not be null");
            return false;
        }
        policy.claims.emplace_back(claim_keys[index], claim_values[index]);
    }
    return true;
}

} // namespace

extern "C" {

const char* lzrc_version(void) {
    return "1.0.0";
}

void lzrc_buffer_free(lzrc_buffer buffer) {
    if (buffer.data != nullptr) {
        secure_zero(buffer.data, buffer.len);
        free(buffer.data);
    }
}

int32_t lzrc_keypair_generate(uint8_t* public_key, uint8_t* secret_key, lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || secret_key == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "public_key and secret_key are required");
        return -2;
    }
    auto pair = mlkem1024_generate();
    if (!pair) {
        return fail(error, pair.error());
    }
    memcpy(public_key, pair->public_key.data(), pair->public_key.size());
    memcpy(secret_key, pair->secret_key.data(), pair->secret_key.size());
    return 0;
}

int32_t lzrc_keypair_from_seed(const uint8_t* seed,
                               uint8_t* public_key,
                               uint8_t* secret_key,
                               lzrc_error* error) {
    clear_error(error);
    if (seed == nullptr || public_key == nullptr || secret_key == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "seed, public_key and secret_key are required");
        return -2;
    }
    auto pair = mlkem1024_from_seed(view(seed, LZRC_SEED_BYTES));
    if (!pair) {
        return fail(error, pair.error());
    }
    memcpy(public_key, pair->public_key.data(), pair->public_key.size());
    memcpy(secret_key, pair->secret_key.data(), pair->secret_key.size());
    return 0;
}

int32_t lzrc_public_key_fingerprint(const uint8_t* public_key,
                                    uint8_t* fingerprint,
                                    lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || fingerprint == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "public_key and fingerprint are required");
        return -2;
    }
    const auto digest = mlkem1024_fingerprint(view(public_key, LZRC_PUBLIC_KEY_BYTES));
    memcpy(fingerprint, digest.data(), digest.size());
    return 0;
}

int32_t lzrc_public_key_validate(const uint8_t* public_key) {
    if (public_key == nullptr) {
        return 0;
    }
    return mlkem1024_validate_public_key(view(public_key, LZRC_PUBLIC_KEY_BYTES)) ? 1 : 0;
}

int32_t lzrc_secret_key_validate(const uint8_t* secret_key) {
    if (secret_key == nullptr) {
        return 0;
    }
    return mlkem1024_validate_secret_key(view(secret_key, LZRC_SECRET_KEY_BYTES)) ? 1 : 0;
}

int32_t lzrc_seal_envelope(const uint8_t* public_key,
                           const uint8_t* plaintext,
                           size_t plaintext_len,
                           const uint8_t* associated_data,
                           size_t associated_data_len,
                           lzrc_buffer* output,
                           lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || output == nullptr || (plaintext == nullptr && plaintext_len != 0)) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_seal_envelope");
        return -2;
    }
    auto sealed = seal_envelope(view(public_key, LZRC_PUBLIC_KEY_BYTES),
                                view(plaintext, plaintext_len),
                                view(associated_data, associated_data_len));
    if (!sealed) {
        return fail(error, sealed.error());
    }
    const int32_t status = copy_out(*sealed, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_open_envelope(const uint8_t* secret_key,
                           const uint8_t* envelope,
                           size_t envelope_len,
                           const uint8_t* associated_data,
                           size_t associated_data_len,
                           lzrc_buffer* output,
                           lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || envelope == nullptr || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_open_envelope");
        return -2;
    }
    auto opened = open_envelope(view(secret_key, LZRC_SECRET_KEY_BYTES),
                                view(envelope, envelope_len),
                                view(associated_data, associated_data_len));
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_seal_binary_envelope(const uint8_t* public_key,
                                  const uint8_t* plaintext,
                                  size_t plaintext_len,
                                  const uint8_t* associated_data,
                                  size_t associated_data_len,
                                  lzrc_buffer* output,
                                  lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || output == nullptr || (plaintext == nullptr && plaintext_len != 0)) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_seal_binary_envelope");
        return -2;
    }
    auto sealed = seal_binary_envelope(view(public_key, LZRC_PUBLIC_KEY_BYTES),
                               view(plaintext, plaintext_len),
                               view(associated_data, associated_data_len));
    if (!sealed) {
        return fail(error, sealed.error());
    }
    const int32_t status = copy_out(*sealed, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_open_binary_envelope(const uint8_t* secret_key,
                                  const uint8_t* sealed_binary_envelope,
                                  size_t sealed_len,
                                  const uint8_t* associated_data,
                                  size_t associated_data_len,
                                  lzrc_buffer* output,
                                  lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || sealed_binary_envelope == nullptr || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_open_binary_envelope");
        return -2;
    }
    auto opened = open_binary_envelope(view(secret_key, LZRC_SECRET_KEY_BYTES),
                               view(sealed_binary_envelope, sealed_len),
                               view(associated_data, associated_data_len));
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_seal_protected_code_image(const uint8_t* public_key,
                                       const uint8_t* protected_code_image,
                                       size_t protected_code_image_len,
                                       uint32_t flags,
                                       uint64_t not_before,
                                       uint64_t expires_at,
                                       const char* engagement_id,
                                       const char* const* claim_keys,
                                       const char* const* claim_values,
                                       size_t claim_count,
                                       lzrc_buffer* output,
                                       lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || protected_code_image == nullptr || protected_code_image_len == 0 || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_seal_protected_code_image");
        return -2;
    }
    ProtectedCodeImagePolicy policy;
    if (!fill_protected_code_image_policy(policy, flags, not_before, expires_at, engagement_id,
                               claim_keys, claim_values, claim_count, error)) {
        return -2;
    }
    auto sealed = seal_protected_code_image(view(public_key, LZRC_PUBLIC_KEY_BYTES),
                                 view(protected_code_image, protected_code_image_len),
                                 policy);
    if (!sealed) {
        return fail(error, sealed.error());
    }
    const int32_t status = copy_out(*sealed, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_open_protected_code_image(const uint8_t* secret_key,
                                       const uint8_t* sealed,
                                       size_t sealed_len,
                                       uint32_t flags,
                                       uint64_t current_time,
                                       const char* engagement_id,
                                       const char* const* claim_keys,
                                       const char* const* claim_values,
                                       size_t claim_count,
                                       lzrc_buffer* output,
                                       lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || sealed == nullptr || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_open_protected_code_image");
        return -2;
    }
    ProtectedCodeImagePolicy policy;
    if (!fill_protected_code_image_policy(policy, flags, 0, 0, engagement_id,
                               claim_keys, claim_values, claim_count, error)) {
        return -2;
    }
    auto opened = open_protected_code_image(view(secret_key, LZRC_SECRET_KEY_BYTES),
                                 view(sealed, sealed_len),
                                 policy,
                                 current_time);
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_base64_encode(const uint8_t* data,
                           size_t data_len,
                           lzrc_buffer* output,
                           lzrc_error* error) {
    clear_error(error);
    if ((data == nullptr && data_len != 0) || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_base64_encode");
        return -2;
    }
    const string encoded = base64_encode(view(data, data_len));
    const int32_t status = copy_out(encoded, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_base64_decode(const char* text,
                           size_t text_len,
                           lzrc_buffer* output,
                           lzrc_error* error) {
    clear_error(error);
    if (text == nullptr || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_base64_decode");
        return -2;
    }
    auto decoded = base64_decode(string_view(text, text_len));
    if (!decoded) {
        return fail(error, decoded.error());
    }
    const int32_t status = copy_out(*decoded, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_hex_encode(const uint8_t* data,
                        size_t data_len,
                        lzrc_buffer* output,
                        lzrc_error* error) {
    clear_error(error);
    if ((data == nullptr && data_len != 0) || output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_hex_encode");
        return -2;
    }
    const string encoded = hex_encode(view(data, data_len));
    const int32_t status = copy_out(encoded, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_session_initiate(const uint8_t* responder_public_key,
                              lzrc_buffer* client_hello,
                              lzrc_session** session,
                              lzrc_error* error) {
    clear_error(error);
    if (responder_public_key == nullptr || client_hello == nullptr || session == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_session_initiate");
        return -2;
    }
    auto offer = SessionFactory::initiate(view(responder_public_key, LZRC_PUBLIC_KEY_BYTES));
    if (!offer) {
        return fail(error, offer.error());
    }
    auto* handle = new (nothrow) lzrc_session{move(offer->session)};
    if (handle == nullptr) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
        return -3;
    }
    const int32_t status = copy_out(offer->hello, client_hello);
    if (status != 0) {
        delete handle;
        set_error(error, ErrorCode::internal_error, "allocation failed");
        return status;
    }
    *session = handle;
    return 0;
}

int32_t lzrc_session_accept(const uint8_t* responder_secret_key,
                            const uint8_t* client_hello,
                            size_t client_hello_len,
                            lzrc_buffer* server_reply,
                            lzrc_session** session,
                            lzrc_error* error) {
    clear_error(error);
    if (responder_secret_key == nullptr || client_hello == nullptr ||
        server_reply == nullptr || session == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_session_accept");
        return -2;
    }
    auto accepted = SessionFactory::accept(view(responder_secret_key, LZRC_SECRET_KEY_BYTES),
                                    view(client_hello, client_hello_len));
    if (!accepted) {
        return fail(error, accepted.error());
    }
    auto* handle = new (nothrow) lzrc_session{move(accepted->session)};
    if (handle == nullptr) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
        return -3;
    }
    const int32_t status = copy_out(accepted->reply, server_reply);
    if (status != 0) {
        delete handle;
        set_error(error, ErrorCode::internal_error, "allocation failed");
        return status;
    }
    *session = handle;
    return 0;
}

int32_t lzrc_session_finish(lzrc_session* session,
                            const uint8_t* server_reply,
                            size_t server_reply_len,
                            lzrc_error* error) {
    clear_error(error);
    if (session == nullptr || server_reply == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_session_finish");
        return -2;
    }
    auto status = session->value.finish(view(server_reply, server_reply_len));
    if (!status) {
        return fail(error, status.error());
    }
    return 0;
}

int32_t lzrc_session_send(lzrc_session* session,
                          const uint8_t* plaintext,
                          size_t plaintext_len,
                          lzrc_buffer* record,
                          lzrc_error* error) {
    clear_error(error);
    if (session == nullptr || record == nullptr || (plaintext == nullptr && plaintext_len != 0)) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_session_send");
        return -2;
    }
    auto sealed = session->value.send(view(plaintext, plaintext_len));
    if (!sealed) {
        return fail(error, sealed.error());
    }
    const int32_t status = copy_out(*sealed, record);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_session_receive(lzrc_session* session,
                             const uint8_t* record,
                             size_t record_len,
                             lzrc_buffer* plaintext,
                             lzrc_error* error) {
    clear_error(error);
    if (session == nullptr || record == nullptr || plaintext == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_session_receive");
        return -2;
    }
    auto opened = session->value.receive(view(record, record_len));
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, plaintext);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

void lzrc_session_free(lzrc_session* session) {
    delete session;
}

int32_t lzrc_license_issue(const uint8_t* public_key,
                           const char* product_id,
                           const char* customer_id,
                           const char* device_id,
                           uint64_t issued_at,
                           uint64_t not_before,
                           uint64_t expires_at,
                           uint64_t features,
                           const char* metadata,
                           lzrc_buffer* token_out,
                           lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || product_id == nullptr || customer_id == nullptr ||
        token_out == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_license_issue");
        return -2;
    }
    License license;
    license.product_id = product_id;
    license.customer_id = customer_id;
    if (device_id != nullptr) {
        license.device_id = device_id;
    }
    license.issued_at = issued_at;
    license.not_before = not_before;
    license.expires_at = expires_at;
    license.features = features;
    if (metadata != nullptr) {
        license.metadata = metadata;
    }
    auto sealed = issue_license(view(public_key, LZRC_PUBLIC_KEY_BYTES), license);
    if (!sealed) {
        return fail(error, sealed.error());
    }
    const int32_t status = copy_out(*sealed, token_out);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_license_verify(const uint8_t* secret_key,
                            const uint8_t* token,
                            size_t token_len,
                            const char* expected_product_id,
                            const char* device_id,
                            uint64_t now_unix,
                            uint64_t required_features,
                            uint64_t* features_out,
                            uint64_t* expires_at_out,
                            lzrc_buffer* customer_id_out,
                            lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || token == nullptr || expected_product_id == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_license_verify");
        return -2;
    }
    auto verified = verify_license(view(secret_key, LZRC_SECRET_KEY_BYTES),
                                   view(token, token_len),
                                   expected_product_id,
                                   device_id != nullptr ? string_view(device_id) : string_view{},
                                   now_unix,
                                   required_features);
    if (!verified) {
        return fail(error, verified.error());
    }
    if (features_out != nullptr) {
        *features_out = verified->features;
    }
    if (expires_at_out != nullptr) {
        *expires_at_out = verified->expires_at;
    }
    if (customer_id_out != nullptr) {
        const int32_t status = copy_out(verified->customer_id, customer_id_out);
        if (status != 0) {
            set_error(error, ErrorCode::internal_error, "allocation failed");
            return status;
        }
    }
    return 0;
}

int32_t lzrc_vault_open_entry(const uint8_t* secret_key,
                              const uint8_t* sealed_vault,
                              size_t sealed_vault_len,
                              const char* entry_name,
                              const char* label,
                              lzrc_buffer* output,
                              lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || sealed_vault == nullptr || entry_name == nullptr ||
        output == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_vault_open_entry");
        return -2;
    }
    auto opened = open_vault_entry(view(secret_key, LZRC_SECRET_KEY_BYTES),
                                   view(sealed_vault, sealed_vault_len),
                                   entry_name,
                                   label != nullptr ? string_view(label) : string_view{});
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_vault_open_licensed_entry(const uint8_t* secret_key,
                                       const uint8_t* sealed_vault,
                                       size_t sealed_vault_len,
                                       const char* entry_name,
                                       const uint8_t* license_token,
                                       size_t license_token_len,
                                       const char* expected_product_id,
                                       const char* device_id,
                                       uint64_t now_unix,
                                       uint64_t required_features,
                                       const char* label,
                                       lzrc_buffer* output,
                                       lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || sealed_vault == nullptr || entry_name == nullptr ||
        license_token == nullptr || expected_product_id == nullptr || output == nullptr) {
        set_error(error,
                  ErrorCode::invalid_argument,
                  "invalid argument to lzrc_vault_open_licensed_entry");
        return -2;
    }
    auto opened = open_licensed_vault_entry(
        view(secret_key, LZRC_SECRET_KEY_BYTES),
        view(sealed_vault, sealed_vault_len),
        entry_name,
        view(license_token, license_token_len),
        expected_product_id,
        device_id != nullptr ? string_view(device_id) : string_view{},
        now_unix,
        required_features,
        label != nullptr ? string_view(label) : string_view{});
    if (!opened) {
        return fail(error, opened.error());
    }
    const int32_t status = copy_out(*opened, output);
    if (status != 0) {
        set_error(error, ErrorCode::internal_error, "allocation failed");
    }
    return status;
}

int32_t lzrc_hybrid_keypair_generate(uint8_t* public_key,
                                     uint8_t* secret_key,
                                     lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || secret_key == nullptr) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_hybrid_keypair_generate");
        return -2;
    }
    auto kp = hybrid_generate();
    if (!kp) return fail(error, kp.error());
    memcpy(public_key, kp->public_key.data(), LZRC_HYBRID_PUBLIC_KEY_BYTES);
    memcpy(secret_key, kp->secret_key.data(), LZRC_HYBRID_SECRET_KEY_BYTES);
    return 0;
}

int32_t lzrc_hybrid_seal_envelope(const uint8_t* public_key,
                                  const uint8_t* plaintext,
                                  size_t plaintext_len,
                                  const uint8_t* associated_data,
                                  size_t associated_data_len,
                                  lzrc_buffer* output,
                                  lzrc_error* error) {
    clear_error(error);
    if (public_key == nullptr || output == nullptr ||
        (plaintext == nullptr && plaintext_len != 0) ||
        (associated_data == nullptr && associated_data_len != 0)) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_hybrid_seal_envelope");
        return -2;
    }
    auto sealed = hybrid_seal_envelope(view(public_key, LZRC_HYBRID_PUBLIC_KEY_BYTES),
                                       view(plaintext, plaintext_len),
                                       view(associated_data, associated_data_len));
    if (!sealed) return fail(error, sealed.error());
    const int32_t status = copy_out(*sealed, output);
    if (status != 0) set_error(error, ErrorCode::internal_error, "allocation failed");
    return status;
}

int32_t lzrc_hybrid_open_envelope(const uint8_t* secret_key,
                                  const uint8_t* envelope,
                                  size_t envelope_len,
                                  const uint8_t* associated_data,
                                  size_t associated_data_len,
                                  lzrc_buffer* output,
                                  lzrc_error* error) {
    clear_error(error);
    if (secret_key == nullptr || envelope == nullptr || output == nullptr ||
        (associated_data == nullptr && associated_data_len != 0)) {
        set_error(error, ErrorCode::invalid_argument, "invalid argument to lzrc_hybrid_open_envelope");
        return -2;
    }
    auto opened = hybrid_open_envelope(view(secret_key, LZRC_HYBRID_SECRET_KEY_BYTES),
                                       view(envelope, envelope_len),
                                       view(associated_data, associated_data_len));
    if (!opened) return fail(error, opened.error());
    const int32_t status = copy_out(*opened, output);
    if (status != 0) set_error(error, ErrorCode::internal_error, "allocation failed");
    return status;
}

} // extern "C"
