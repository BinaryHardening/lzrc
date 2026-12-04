#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"
#include "lzrc/transport.hpp"

namespace lzrc {

using namespace std;

// Allowlist of trusted peer devices/validators/nodes identified by their
// ML-KEM-1024 public key SHA-256 fingerprint.
class DeviceRegistry {
public:
    [[nodiscard]] Result<void> add_peer(string_view peer_id, span<const byte> public_key);
    [[nodiscard]] bool has_fingerprint(const Digest256& fingerprint) const noexcept;
    [[nodiscard]] Result<pair<string, MlKemPublicKey>> lookup(const Digest256& fingerprint) const;

private:
    map<Digest256, pair<string, MlKemPublicKey>> peers_{};
};

// Mutually authenticated post-quantum peer-to-peer channel (KEMTLS-style).
// BOTH peers prove possession of their pinned ML-KEM-1024 secret keys during
// the handshake; unauthorized devices and impersonators are rejected before
// any application data is exchanged.
class MutualChannel {
public:
    MutualChannel() = default;
    MutualChannel(const MutualChannel&) = delete;
    MutualChannel& operator=(const MutualChannel&) = delete;
    MutualChannel(MutualChannel&&) noexcept = default;
    MutualChannel& operator=(MutualChannel&&) noexcept = default;
    ~MutualChannel();

    [[nodiscard]] static Result<MutualChannel> connect(
        unique_ptr<ByteStream> stream,
        span<const byte> own_public_key,
        span<const byte> own_secret_key,
        span<const byte> peer_public_key,
        uint32_t max_frame_bytes = transport_default_max_frame_bytes);

    [[nodiscard]] static Result<MutualChannel> accept(
        unique_ptr<ByteStream> stream,
        span<const byte> own_secret_key,
        const DeviceRegistry& allowed_peers,
        uint32_t max_frame_bytes = transport_default_max_frame_bytes);

    [[nodiscard]] const string& peer_id() const noexcept { return peer_id_; }
    [[nodiscard]] const Digest256& peer_fingerprint() const noexcept { return peer_fingerprint_; }

    [[nodiscard]] Result<void> send(span<const byte> plaintext);
    [[nodiscard]] Result<void> send_text(string_view text);
    [[nodiscard]] Result<SecureVector> receive();
    void close() noexcept;

private:
    MutualChannel(unique_ptr<ByteStream> stream,
                  SecureArray<32> send_key,
                  SecureArray<32> recv_key,
                  SecureArray<4> send_prefix,
                  SecureArray<4> recv_prefix,
                  Digest256 transcript,
                  string peer_id,
                  Digest256 peer_fingerprint,
                  uint32_t max_frame_bytes);

    unique_ptr<ByteStream> stream_{};
    SecureArray<32> send_key_{};
    SecureArray<32> recv_key_{};
    SecureArray<4> send_prefix_{};
    SecureArray<4> recv_prefix_{};
    Digest256 transcript_{};
    string peer_id_{};
    Digest256 peer_fingerprint_{};
    uint64_t send_seq_{0};
    uint64_t recv_seq_{0};
    uint32_t max_frame_bytes_{transport_default_max_frame_bytes};
};

} // namespace lzrc
