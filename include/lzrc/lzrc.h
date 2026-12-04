/* lzrc-mlkem C ABI.
 *
 * Every function that can fail reports through lzrc_error. A zero return value
 * means success. Buffers returned through lzrc_buffer must be released with
 * lzrc_buffer_free. Secret keys and opened plaintext are zeroized before they
 * are released.
 */
#ifndef LZRC_MLKEM_H
#define LZRC_MLKEM_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#  if defined(LZRC_BUILDING_DLL)
#    define LZRC_API __declspec(dllexport)
#  else
#    define LZRC_API
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define LZRC_API __attribute__((visibility("default")))
#else
#  define LZRC_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define LZRC_PUBLIC_KEY_BYTES 1568
#define LZRC_SECRET_KEY_BYTES 3168
#define LZRC_CIPHERTEXT_BYTES 1568
#define LZRC_SHARED_SECRET_BYTES 32
#define LZRC_SEED_BYTES 64
#define LZRC_HYBRID_PUBLIC_KEY_BYTES 1600
#define LZRC_HYBRID_SECRET_KEY_BYTES 3200
#define LZRC_HYBRID_CIPHERTEXT_BYTES 1600
#define LZRC_ERROR_MESSAGE_BYTES 256

typedef struct lzrc_error {
    int32_t code;
    char message[LZRC_ERROR_MESSAGE_BYTES];
} lzrc_error;

typedef struct lzrc_buffer {
    uint8_t* data;
    size_t len;
} lzrc_buffer;

typedef struct lzrc_session lzrc_session;

LZRC_API const char* lzrc_version(void);

LZRC_API void lzrc_buffer_free(lzrc_buffer buffer);

LZRC_API int32_t lzrc_keypair_generate(uint8_t* public_key,
                                       uint8_t* secret_key,
                                       lzrc_error* error);

LZRC_API int32_t lzrc_keypair_from_seed(const uint8_t* seed,
                                        uint8_t* public_key,
                                        uint8_t* secret_key,
                                        lzrc_error* error);

LZRC_API int32_t lzrc_public_key_fingerprint(const uint8_t* public_key,
                                             uint8_t* fingerprint,
                                             lzrc_error* error);

LZRC_API int32_t lzrc_public_key_validate(const uint8_t* public_key);

LZRC_API int32_t lzrc_secret_key_validate(const uint8_t* secret_key);

LZRC_API int32_t lzrc_seal_envelope(const uint8_t* public_key,
                                    const uint8_t* plaintext,
                                    size_t plaintext_len,
                                    const uint8_t* associated_data,
                                    size_t associated_data_len,
                                    lzrc_buffer* output,
                                    lzrc_error* error);

LZRC_API int32_t lzrc_open_envelope(const uint8_t* secret_key,
                                    const uint8_t* envelope,
                                    size_t envelope_len,
                                    const uint8_t* associated_data,
                                    size_t associated_data_len,
                                    lzrc_buffer* output,
                                    lzrc_error* error);

LZRC_API int32_t lzrc_seal_binary_envelope(const uint8_t* public_key,
                                           const uint8_t* plaintext,
                                           size_t plaintext_len,
                                           const uint8_t* associated_data,
                                           size_t associated_data_len,
                                           lzrc_buffer* output,
                                           lzrc_error* error);

LZRC_API int32_t lzrc_open_binary_envelope(const uint8_t* secret_key,
                                           const uint8_t* sealed_binary_envelope,
                                           size_t sealed_len,
                                           const uint8_t* associated_data,
                                           size_t associated_data_len,
                                           lzrc_buffer* output,
                                           lzrc_error* error);

#define LZRC_PROTECTED_CODE_IMAGE_FLAG_SINGLE_USE 0x01
#define LZRC_PROTECTED_CODE_IMAGE_FLAG_ENV_BOUND 0x02
#define LZRC_PROTECTED_CODE_IMAGE_MAX_BYTES ((size_t)64 * 1024 * 1024)

/* Hardened, environment-bound protected code image sealing. */
LZRC_API int32_t lzrc_seal_protected_code_image(const uint8_t* public_key,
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
                                                lzrc_error* error);

LZRC_API int32_t lzrc_open_protected_code_image(const uint8_t* secret_key,
                                                const uint8_t* sealed,
                                                size_t sealed_len,
                                                uint32_t flags,
                                                uint64_t current_time,
                                                const char* engagement_id,
                                                const char* const* claim_keys,
                                                const char* const* claim_values,
                                                size_t claim_count,
                                                lzrc_buffer* output,
                                                lzrc_error* error);

LZRC_API int32_t lzrc_base64_encode(const uint8_t* data,
                                    size_t data_len,
                                    lzrc_buffer* output,
                                    lzrc_error* error);

LZRC_API int32_t lzrc_base64_decode(const char* text,
                                    size_t text_len,
                                    lzrc_buffer* output,
                                    lzrc_error* error);

LZRC_API int32_t lzrc_hex_encode(const uint8_t* data,
                                 size_t data_len,
                                 lzrc_buffer* output,
                                 lzrc_error* error);

/* Initiator side. Returns a client hello and a session handle. */
LZRC_API int32_t lzrc_session_initiate(const uint8_t* responder_public_key,
                                       lzrc_buffer* client_hello,
                                       lzrc_session** session,
                                       lzrc_error* error);

/* Responder side. Returns a server reply and an established session handle. */
LZRC_API int32_t lzrc_session_accept(const uint8_t* responder_secret_key,
                                     const uint8_t* client_hello,
                                     size_t client_hello_len,
                                     lzrc_buffer* server_reply,
                                     lzrc_session** session,
                                     lzrc_error* error);

LZRC_API int32_t lzrc_session_finish(lzrc_session* session,
                                     const uint8_t* server_reply,
                                     size_t server_reply_len,
                                     lzrc_error* error);

LZRC_API int32_t lzrc_session_send(lzrc_session* session,
                                   const uint8_t* plaintext,
                                   size_t plaintext_len,
                                   lzrc_buffer* record,
                                   lzrc_error* error);

LZRC_API int32_t lzrc_session_receive(lzrc_session* session,
                                      const uint8_t* record,
                                      size_t record_len,
                                      lzrc_buffer* plaintext,
                                      lzrc_error* error);

LZRC_API void lzrc_session_free(lzrc_session* session);

/* Post-quantum device-bound & expiring license tokens. */
LZRC_API int32_t lzrc_license_issue(const uint8_t* public_key,
                                    const char* product_id,
                                    const char* customer_id,
                                    const char* device_id,
                                    uint64_t issued_at,
                                    uint64_t not_before,
                                    uint64_t expires_at,
                                    uint64_t features,
                                    const char* metadata,
                                    lzrc_buffer* token_out,
                                    lzrc_error* error);

LZRC_API int32_t lzrc_license_verify(const uint8_t* secret_key,
                                     const uint8_t* token,
                                     size_t token_len,
                                     const char* expected_product_id,
                                     const char* device_id,
                                     uint64_t now_unix,
                                     uint64_t required_features,
                                     uint64_t* features_out,
                                     uint64_t* expires_at_out,
                                     lzrc_buffer* customer_id_out,
                                     lzrc_error* error);

/* In-memory post-quantum asset vault (.lzvault). */
LZRC_API int32_t lzrc_vault_open_entry(const uint8_t* secret_key,
                                       const uint8_t* sealed_vault,
                                       size_t sealed_vault_len,
                                       const char* entry_name,
                                       const char* label,
                                       lzrc_buffer* output,
                                       lzrc_error* error);

LZRC_API int32_t lzrc_vault_open_licensed_entry(const uint8_t* secret_key,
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
                                                lzrc_error* error);

/* Hybrid X25519 + ML-KEM-1024 envelopes. */
LZRC_API int32_t lzrc_hybrid_keypair_generate(uint8_t* public_key,
                                              uint8_t* secret_key,
                                              lzrc_error* error);

LZRC_API int32_t lzrc_hybrid_seal_envelope(const uint8_t* public_key,
                                           const uint8_t* plaintext,
                                           size_t plaintext_len,
                                           const uint8_t* associated_data,
                                           size_t associated_data_len,
                                           lzrc_buffer* output,
                                           lzrc_error* error);

LZRC_API int32_t lzrc_hybrid_open_envelope(const uint8_t* secret_key,
                                           const uint8_t* envelope,
                                           size_t envelope_len,
                                           const uint8_t* associated_data,
                                           size_t associated_data_len,
                                           lzrc_buffer* output,
                                           lzrc_error* error);

#ifdef __cplusplus
}
#endif

#endif /* LZRC_MLKEM_H */
