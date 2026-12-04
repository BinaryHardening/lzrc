#include "lzrc/mesh.hpp"

#include <cstring>
#include <limits>

#include "format.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view mesh_hello_magic = "LZRCMSH1";
constexpr string_view mesh_rec_magic = "LZRCMRC1";
constexpr uint8_t mesh_version = 1;
constexpr size_t client_hello_len = 8 + 4 + 32 + 32 + mlkem1024_ciphertext_bytes; // 1644
constexpr size_t server_reply_len = 8 + 4 + 32 + mlkem1024_ciphertext_bytes + 32; // 1644
constexpr size_t client_finish_len = 32;

Result<void> write_mesh_frame(ByteStream& stream, span<const byte> data, uint32_t max_bytes) {
    if (data.size() > max_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "mesh frame exceeds limit"));
    }
    byte hdr[4];
    detail::put_u32(hdr, static_cast<uint32_t>(data.size()));
    auto r = stream.write_all(span<const byte>(hdr, 4));
    if (!r) return r;
    if (!data.empty()) return stream.write_all(data);
    return {};
}

Result<SecureVector> read_mesh_frame(ByteStream& stream, uint32_t max_bytes) {
    byte hdr[4];
    auto r = stream.read_exact(span<byte>(hdr, 4));
    if (!r) return unexpected(r.error());
    const uint32_t len = detail::get_u32(hdr);
    if (len > max_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "incoming mesh frame exceeds limit"));
    }
    SecureVector buf(len);
    if (len > 0) {
        auto b = stream.read_exact(buf.as_span());
        if (!b) return unexpected(b.error());
    }
    return buf;
}

SecureVector expand_mesh_label(span<const byte> prk, string_view label, size_t len) {
    SecureVector in(label.size() + 1);
    memcpy(in.data(), label.data(), label.size());
    in.data()[label.size()] = byte{1};
    const Digest256 mac = hmac_sha256(prk, in.as_span());
    SecureVector out(len);
    memcpy(out.data(), mac.data(), len);
    return out;
}

struct MeshKeys {
    SecureArray<32> c2s_key;
    SecureArray<32> s2c_key;
    SecureArray<4> c2s_prefix;
    SecureArray<4> s2c_prefix;
    SecureArray<32> server_confirm_key;
    SecureArray<32> client_confirm_key;
};

MeshKeys derive_mesh_keys(span<const byte> ss1,
                          span<const byte> ss2,
                          const Digest256& transcript) {
    SecureVector ikm(64);
    memcpy(ikm.data(), ss1.data(), 32);
    memcpy(ikm.data() + 32, ss2.data(), 32);
    const string_view info = "LZRC-MUTUAL-MLKEM1024/v1";
    SecureVector prk = hkdf_sha256(
        ikm.as_span(),
        span<const byte>(transcript.data(), transcript.size()),
        span<const byte>(reinterpret_cast<const byte*>(info.data()), info.size()),
        32);

    MeshKeys k;
    SecureVector t = expand_mesh_label(prk.as_span(), "c2s-key", 32);
    memcpy(k.c2s_key.data(), t.data(), 32);
    t = expand_mesh_label(prk.as_span(), "s2c-key", 32);
    memcpy(k.s2c_key.data(), t.data(), 32);
    t = expand_mesh_label(prk.as_span(), "c2s-nonce", 4);
    memcpy(k.c2s_prefix.data(), t.data(), 4);
    t = expand_mesh_label(prk.as_span(), "s2c-nonce", 4);
    memcpy(k.s2c_prefix.data(), t.data(), 4);
    t = expand_mesh_label(prk.as_span(), "srv-confirm", 32);
    memcpy(k.server_confirm_key.data(), t.data(), 32);
    t = expand_mesh_label(prk.as_span(), "cli-confirm", 32);
    memcpy(k.client_confirm_key.data(), t.data(), 32);
    return k;
}

array<byte, 12> mesh_nonce(span<const byte> prefix, uint64_t seq) {
    array<byte, 12> n{};
    memcpy(n.data(), prefix.data(), 4);
    for (unsigned i = 0; i < 8; ++i) {
        n[4 + i] = static_cast<byte>((seq >> (56U - i * 8U)) & 0xFFU);
    }
    return n;
}

} // namespace

Result<void> DeviceRegistry::add_peer(string_view peer_id, span<const byte> public_key) {
    if (peer_id.empty() || public_key.size() != mlkem1024_public_key_bytes ||
        !mlkem1024_validate_public_key(public_key)) {
        return unexpected(Error(ErrorCode::invalid_key, "invalid peer_id or ML-KEM-1024 public key"));
    }
    MlKemPublicKey pk{};
    memcpy(pk.data(), public_key.data(), mlkem1024_public_key_bytes);
    const Digest256 fp = mlkem1024_fingerprint(public_key);
    peers_[fp] = {string(peer_id), pk};
    return {};
}

bool DeviceRegistry::has_fingerprint(const Digest256& fingerprint) const noexcept {
    return peers_.find(fingerprint) != peers_.end();
}

Result<pair<string, MlKemPublicKey>> DeviceRegistry::lookup(const Digest256& fingerprint) const {
    auto it = peers_.find(fingerprint);
    if (it == peers_.end()) {
        return unexpected(Error(ErrorCode::authentication_failed, "untrusted peer device fingerprint"));
    }
    return it->second;
}

MutualChannel::MutualChannel(unique_ptr<ByteStream> stream,
                             SecureArray<32> send_key,
                             SecureArray<32> recv_key,
                             SecureArray<4> send_prefix,
                             SecureArray<4> recv_prefix,
                             Digest256 transcript,
                             string peer_id,
                             Digest256 peer_fingerprint,
                             uint32_t max_frame_bytes)
    : stream_(move(stream)),
      send_key_(move(send_key)),
      recv_key_(move(recv_key)),
      send_prefix_(move(send_prefix)),
      recv_prefix_(move(recv_prefix)),
      transcript_(transcript),
      peer_id_(move(peer_id)),
      peer_fingerprint_(peer_fingerprint),
      max_frame_bytes_(max_frame_bytes) {}

MutualChannel::~MutualChannel() { close(); }

void MutualChannel::close() noexcept {
    if (stream_) {
        stream_->close();
        stream_.reset();
    }
}

Result<MutualChannel> MutualChannel::connect(unique_ptr<ByteStream> stream,
                                             span<const byte> own_public_key,
                                             span<const byte> own_secret_key,
                                             span<const byte> peer_public_key,
                                             uint32_t max_frame_bytes) {
    if (!stream || own_public_key.size() != mlkem1024_public_key_bytes ||
        own_secret_key.size() != mlkem1024_secret_key_bytes ||
        peer_public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid MutualChannel::connect arguments"));
    }

    auto enc1 = mlkem1024_encapsulate(peer_public_key);
    if (!enc1) return unexpected(enc1.error());
    auto cli_rand = random_bytes(32);
    if (!cli_rand) return unexpected(cli_rand.error());
    const Digest256 own_fp = mlkem1024_fingerprint(own_public_key);
    const Digest256 peer_fp = mlkem1024_fingerprint(peer_public_key);

    // Flight 1: ClientHello = magic(8) | ver(1) | 0,0,0 | own_fp(32) | cli_rand(32) | ct1(1568)
    SecureVector hello(client_hello_len);
    detail::put_magic(hello.data(), mesh_hello_magic);
    hello.data()[8] = byte{mesh_version};
    hello.data()[9] = byte{0};
    hello.data()[10] = byte{0};
    hello.data()[11] = byte{0};
    memcpy(hello.data() + 12, own_fp.data(), 32);
    memcpy(hello.data() + 44, cli_rand->data(), 32);
    memcpy(hello.data() + 76, enc1->ciphertext.data(), mlkem1024_ciphertext_bytes);

    auto w1 = write_mesh_frame(*stream, hello.as_span(), max_frame_bytes);
    if (!w1) return unexpected(w1.error());

    // Flight 2: ServerReply = magic(8) | ver(1) | 0,0,0 | srv_rand(32) | ct2(1568) | srv_confirm(32)
    auto reply = read_mesh_frame(*stream, max_frame_bytes);
    if (!reply) return unexpected(reply.error());
    if (reply->size() != server_reply_len || !detail::has_magic(reply->as_span(), mesh_hello_magic) ||
        reply->data()[8] != byte{mesh_version} || reply->data()[9] != byte{0} ||
        reply->data()[10] != byte{0} || reply->data()[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid mesh server reply"));
    }

    const span<const byte> ct2 = reply->as_span().subspan(44, mlkem1024_ciphertext_bytes);
    const span<const byte> srv_confirm = reply->as_span().subspan(44 + mlkem1024_ciphertext_bytes, 32);
    auto ss2 = mlkem1024_decapsulate(ct2, own_secret_key);
    if (!ss2) return unexpected(ss2.error());

    // Transcript = SHA-256(hello || reply_without_confirm)
    SecureVector tx_in(hello.size() + 44 + mlkem1024_ciphertext_bytes);
    memcpy(tx_in.data(), hello.data(), hello.size());
    memcpy(tx_in.data() + hello.size(), reply->data(), 44 + mlkem1024_ciphertext_bytes);
    const Digest256 transcript = sha256(tx_in.as_span());

    MeshKeys keys = derive_mesh_keys(enc1->shared_secret.as_span(), ss2->as_span(), transcript);
    const Digest256 expected_srv_confirm = hmac_sha256(
        keys.server_confirm_key.as_span(), span<const byte>(transcript.data(), transcript.size()));
    if (!constant_time_equal(span<const byte>(expected_srv_confirm), srv_confirm)) {
        return unexpected(Error(ErrorCode::authentication_failed, "mesh server confirmation failed"));
    }

    // Flight 3: ClientFinish = cli_confirm(32) proving client holds own_secret_key
    const Digest256 cli_confirm = hmac_sha256(
        keys.client_confirm_key.as_span(), span<const byte>(transcript.data(), transcript.size()));
    auto w3 = write_mesh_frame(*stream, span<const byte>(cli_confirm.data(), 32), max_frame_bytes);
    if (!w3) return unexpected(w3.error());

    return MutualChannel(move(stream),
                         move(keys.c2s_key),
                         move(keys.s2c_key),
                         move(keys.c2s_prefix),
                         move(keys.s2c_prefix),
                         transcript,
                         "server",
                         peer_fp,
                         max_frame_bytes);
}

Result<MutualChannel> MutualChannel::accept(unique_ptr<ByteStream> stream,
                                            span<const byte> own_secret_key,
                                            const DeviceRegistry& allowed_peers,
                                            uint32_t max_frame_bytes) {
    if (!stream || own_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid MutualChannel::accept arguments"));
    }

    auto hello = read_mesh_frame(*stream, max_frame_bytes);
    if (!hello) return unexpected(hello.error());
    if (hello->size() != client_hello_len || !detail::has_magic(hello->as_span(), mesh_hello_magic) ||
        hello->data()[8] != byte{mesh_version} || hello->data()[9] != byte{0} ||
        hello->data()[10] != byte{0} || hello->data()[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid mesh client hello"));
    }

    Digest256 client_fp{};
    memcpy(client_fp.data(), hello->data() + 12, 32);
    auto peer = allowed_peers.lookup(client_fp);
    if (!peer) return unexpected(peer.error());

    const span<const byte> ct1 = hello->as_span().subspan(76, mlkem1024_ciphertext_bytes);
    auto ss1 = mlkem1024_decapsulate(ct1, own_secret_key);
    if (!ss1) return unexpected(ss1.error());

    // Encapsulate back to the allowlisted client device's pinned ML-KEM-1024 public key
    auto enc2 = mlkem1024_encapsulate(peer->second);
    if (!enc2) return unexpected(enc2.error());
    auto srv_rand = random_bytes(32);
    if (!srv_rand) return unexpected(srv_rand.error());

    SecureVector reply(server_reply_len);
    detail::put_magic(reply.data(), mesh_hello_magic);
    reply.data()[8] = byte{mesh_version};
    reply.data()[9] = byte{0};
    reply.data()[10] = byte{0};
    reply.data()[11] = byte{0};
    memcpy(reply.data() + 12, srv_rand->data(), 32);
    memcpy(reply.data() + 44, enc2->ciphertext.data(), mlkem1024_ciphertext_bytes);

    SecureVector tx_in(hello->size() + 44 + mlkem1024_ciphertext_bytes);
    memcpy(tx_in.data(), hello->data(), hello->size());
    memcpy(tx_in.data() + hello->size(), reply.data(), 44 + mlkem1024_ciphertext_bytes);
    const Digest256 transcript = sha256(tx_in.as_span());

    MeshKeys keys = derive_mesh_keys(ss1->as_span(), enc2->shared_secret.as_span(), transcript);
    const Digest256 srv_confirm = hmac_sha256(
        keys.server_confirm_key.as_span(), span<const byte>(transcript.data(), transcript.size()));
    memcpy(reply.data() + 44 + mlkem1024_ciphertext_bytes, srv_confirm.data(), 32);

    auto w2 = write_mesh_frame(*stream, reply.as_span(), max_frame_bytes);
    if (!w2) return unexpected(w2.error());

    // Verify Flight 3: ClientFinish
    auto finish = read_mesh_frame(*stream, max_frame_bytes);
    if (!finish) return unexpected(finish.error());
    if (finish->size() != client_finish_len) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid mesh client finish"));
    }
    const Digest256 expected_cli_confirm = hmac_sha256(
        keys.client_confirm_key.as_span(), span<const byte>(transcript.data(), transcript.size()));
    if (!constant_time_equal(span<const byte>(expected_cli_confirm), finish->as_span())) {
        return unexpected(Error(ErrorCode::authentication_failed, "mesh client authentication failed"));
    }

    return MutualChannel(move(stream),
                         move(keys.s2c_key),
                         move(keys.c2s_key),
                         move(keys.s2c_prefix),
                         move(keys.c2s_prefix),
                         transcript,
                         peer->first,
                         client_fp,
                         max_frame_bytes);
}

Result<void> MutualChannel::send(span<const byte> plaintext) {
    if (!stream_) return unexpected(Error(ErrorCode::io_error, "mutual channel is closed"));
    if (send_seq_ == numeric_limits<uint64_t>::max()) {
        return unexpected(Error(ErrorCode::invalid_argument, "sequence exhausted"));
    }
    byte hdr[20];
    detail::put_magic(hdr, mesh_rec_magic);
    hdr[8] = byte{mesh_version};
    hdr[9] = byte{0};
    hdr[10] = byte{0};
    hdr[11] = byte{0};
    detail::put_u64(hdr + 12, send_seq_);

    SecureVector aad(32 + sizeof(hdr));
    memcpy(aad.data(), transcript_.data(), 32);
    memcpy(aad.data() + 32, hdr, sizeof(hdr));

    const auto nonce = mesh_nonce(send_prefix_.as_span(), send_seq_);
    auto sealed = aead_seal(send_key_.as_span(), nonce, aad.as_span(), plaintext);
    if (!sealed) return unexpected(sealed.error());

    SecureVector frame(sizeof(hdr) + sealed->size());
    memcpy(frame.data(), hdr, sizeof(hdr));
    memcpy(frame.data() + sizeof(hdr), sealed->data(), sealed->size());
    auto w = write_mesh_frame(*stream_, frame.as_span(), max_frame_bytes_);
    if (!w) return w;
    ++send_seq_;
    return {};
}

Result<void> MutualChannel::send_text(string_view text) {
    return send(span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size()));
}

Result<SecureVector> MutualChannel::receive() {
    if (!stream_) return unexpected(Error(ErrorCode::io_error, "mutual channel is closed"));
    if (recv_seq_ == numeric_limits<uint64_t>::max()) {
        return unexpected(Error(ErrorCode::invalid_argument, "sequence exhausted"));
    }
    auto frame = read_mesh_frame(*stream_, max_frame_bytes_);
    if (!frame) return unexpected(frame.error());
    if (frame->size() < 20 + 16 || !detail::has_magic(frame->as_span(), mesh_rec_magic) ||
        frame->data()[8] != byte{mesh_version} || frame->data()[9] != byte{0} ||
        frame->data()[10] != byte{0} || frame->data()[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid mesh record header"));
    }
    const uint64_t seq = detail::get_u64(frame->data() + 12);
    if (seq != recv_seq_) {
        return unexpected(Error(ErrorCode::authentication_failed, "mesh record out of order or replayed"));
    }
    SecureVector aad(32 + 20);
    memcpy(aad.data(), transcript_.data(), 32);
    memcpy(aad.data() + 32, frame->data(), 20);
    const auto nonce = mesh_nonce(recv_prefix_.as_span(), seq);
    auto opened = aead_open(recv_key_.as_span(), nonce, aad.as_span(), frame->as_span().subspan(20));
    if (!opened) return unexpected(opened.error());
    ++recv_seq_;
    return opened;
}

} // namespace lzrc
