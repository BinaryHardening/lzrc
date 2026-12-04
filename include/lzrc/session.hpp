#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t session_hello_bytes = 1612;
inline constexpr size_t session_reply_bytes = 76;
inline constexpr size_t session_record_header_bytes = 24;
inline constexpr size_t session_max_record_bytes = 16 * 1024 * 1024;

struct SessionFactory;

// A two-party, one-way-authenticated keyed session. The initiator knows the
// responder's ML-KEM-1024 public key. The responder does not authenticate the
// initiator; it only proves possession of its own secret key and derives a
// pair of directional keys. Records are strictly ordered over a reliable
// transport and are rejected if replayed, reordered, or modified.
class Session {
public:
    Session() = default;
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) noexcept = default;
    Session& operator=(Session&&) noexcept = default;
    ~Session() = default;

    [[nodiscard]] Result<void> finish(span<const byte> server_reply);

    [[nodiscard]] bool established() const noexcept { return established_; }

    [[nodiscard]] Result<SecureVector> send(span<const byte> plaintext);
    [[nodiscard]] Result<SecureVector> receive(span<const byte> record);
    [[nodiscard]] Result<SecureVector> send_text(string_view text);

    // Mid-session post-quantum forward-secret rekeying (Post-Compromise Security).
    // Initiator encapsulates a fresh ML-KEM-1024 secret, sends it inside an
    // authenticated session record, and both peers ratchet into new directional
    // keys and reset sequence numbers.
    [[nodiscard]] Result<SecureVector> rekey_initiate(span<const byte> peer_public_key);
    [[nodiscard]] Result<void> rekey_accept(span<const byte> own_secret_key,
                                            span<const byte> rekey_record);
    [[nodiscard]] uint64_t epoch() const noexcept { return epoch_; }

private:
    friend struct SessionFactory;

    enum class Role {
        initiator,
        responder,
    };

    Role role_{Role::initiator};
    SecureArray<32> send_key_{};
    SecureArray<32> recv_key_{};
    SecureArray<4> send_nonce_prefix_{};
    SecureArray<4> recv_nonce_prefix_{};
    Digest256 transcript_{};
    SecureArray<32> pending_secret_{};
    SecureVector pending_hello_{};
    uint64_t send_sequence_{0};
    uint64_t recv_sequence_{0};
    uint64_t epoch_{0};
    bool established_{false};
};

struct SessionOffer {
    SecureVector hello;
    Session session;
};

struct SessionAccept {
    SecureVector reply;
    Session session;
};

// The handshake factories live in a separate type so that the offer and accept
// results can contain a complete Session while the factories still have access
// to its private state.
struct SessionFactory {
    [[nodiscard]] static Result<SessionOffer> initiate(span<const byte> responder_public_key);
    [[nodiscard]] static Result<SessionAccept> accept(span<const byte> responder_secret_key,
                                                       span<const byte> client_hello);
};

} // namespace lzrc
