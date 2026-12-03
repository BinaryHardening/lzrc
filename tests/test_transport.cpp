#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include "lzrc/mlkem1024.hpp"
#include "lzrc/transport.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

// Thread-safe in-memory pipe simulating OS pipes / IPC with fragmented reads.
struct PipeHalf {
    mutex mtx;
    condition_variable cv;
    deque<byte> queue;
    bool closed{false};
};

class PipeStream final : public ByteStream {
public:
    PipeStream(shared_ptr<PipeHalf> in_pipe, shared_ptr<PipeHalf> out_pipe)
        : in_(move(in_pipe)), out_(move(out_pipe)) {}

    ~PipeStream() override { close(); }

    Result<void> read_exact(span<byte> buffer) override {
        size_t got = 0;
        unique_lock<mutex> lock(in_->mtx);
        while (got < buffer.size()) {
            in_->cv.wait(lock, [&] { return !in_->queue.empty() || in_->closed; });
            if (in_->queue.empty() && in_->closed) {
                return unexpected(Error(ErrorCode::io_error, "pipe EOF"));
            }
            const size_t step = min<size_t>({buffer.size() - got, in_->queue.size(), 13});
            for (size_t i = 0; i < step; ++i) {
                buffer[got++] = in_->queue.front();
                in_->queue.pop_front();
            }
        }
        return {};
    }

    Result<void> write_all(span<const byte> buffer) override {
        lock_guard<mutex> lock(out_->mtx);
        if (out_->closed) {
            return unexpected(Error(ErrorCode::io_error, "pipe broken"));
        }
        for (byte b : buffer) {
            out_->queue.push_back(b);
        }
        out_->cv.notify_all();
        return {};
    }

    void close() noexcept override {
        if (out_) {
            lock_guard<mutex> lock(out_->mtx);
            out_->closed = true;
            out_->cv.notify_all();
        }
    }

private:
    shared_ptr<PipeHalf> in_;
    shared_ptr<PipeHalf> out_;
};

void forward_frame(ByteStream& src, ByteStream& dst, bool flip_last_byte, vector<byte>* capture = nullptr) {
    byte hdr[4];
    if (!src.read_exact(span<byte>(hdr, 4))) return;
    const uint32_t len = static_cast<uint32_t>(hdr[0]) |
                         (static_cast<uint32_t>(hdr[1]) << 8) |
                         (static_cast<uint32_t>(hdr[2]) << 16) |
                         (static_cast<uint32_t>(hdr[3]) << 24);
    vector<byte> frame(4 + len);
    memcpy(frame.data(), hdr, 4);
    if (len > 0 && !src.read_exact(span<byte>(frame.data() + 4, len))) return;
    if (flip_last_byte && len > 0) {
        frame.back() ^= byte{0x01};
    }
    if (capture) {
        *capture = frame;
    }
    (void)dst.write_all(frame);
}

void test_real_tcp_bidirectional_and_large_payload() {
    auto server_kp = mlkem1024_generate();
    CHECK(server_kp.has_value());

    auto listener = TcpListener::bind("127.0.0.1", 0);
    CHECK(listener.has_value());
    const uint16_t port = listener->local_port();
    CHECK(port != 0);

    vector<byte> large_blob(256 * 1024);
    for (size_t i = 0; i < large_blob.size(); ++i) {
        large_blob[i] = static_cast<byte>((i * 37 + 11) & 0xFF);
    }

    bool server_ok = false;
    thread server_thread([&] {
        auto ch = listener->accept_secure(server_kp->secret_key.as_span());
        if (!ch) return;
        auto m1 = ch->receive();
        if (!m1 || m1->to_string() != "service:auth-request") return;
        if (!ch->send_text("service:auth-granted")) return;
        auto m2 = ch->receive();
        if (!m2 || m2->size() != large_blob.size()) return;
        if (memcmp(m2->data(), large_blob.data(), large_blob.size()) != 0) return;
        if (!ch->send_text("blob:verified")) return;
        server_ok = true;
    });

    auto client = connect_tcp_secure("127.0.0.1", port, server_kp->public_key);
    CHECK(client.has_value());
    CHECK(client->send_text("service:auth-request").has_value());
    auto r1 = client->receive();
    CHECK(r1.has_value());
    CHECK(r1->to_string() == "service:auth-granted");

    CHECK(client->send(large_blob).has_value());
    auto r2 = client->receive();
    CHECK(r2.has_value());
    CHECK(r2->to_string() == "blob:verified");

    server_thread.join();
    CHECK(server_ok);
}

void test_real_tcp_mitm_tamper_rejected() {
    auto server_kp = mlkem1024_generate();
    CHECK(server_kp.has_value());

    auto server_listener = TcpListener::bind("127.0.0.1", 0);
    auto proxy_listener = TcpListener::bind("127.0.0.1", 0);
    CHECK(server_listener.has_value() && proxy_listener.has_value());

    bool server_rejected = false;
    thread server_thread([&] {
        auto ch = server_listener->accept_secure(server_kp->secret_key.as_span());
        if (!ch) return;
        auto msg = ch->receive();
        server_rejected = !msg.has_value();
    });

    thread proxy_thread([&] {
        auto c2p = proxy_listener->accept_raw();
        auto p2s = connect_tcp_raw("127.0.0.1", server_listener->local_port());
        if (!c2p || !p2s) return;
        // Forward handshake untouched
        forward_frame(**c2p, **p2s, false);
        forward_frame(**p2s, **c2p, false);
        // Flip 1 bit in the first encrypted data record
        forward_frame(**c2p, **p2s, true);
    });

    auto client = connect_tcp_secure("127.0.0.1", proxy_listener->local_port(), server_kp->public_key);
    CHECK(client.has_value());
    CHECK(client->send_text("transfer:1000000").has_value());

    proxy_thread.join();
    server_thread.join();
    CHECK_MESSAGE(server_rejected, "MITM-tampered TCP frame must be rejected");
}

void test_real_tcp_replay_rejected() {
    auto server_kp = mlkem1024_generate();
    CHECK(server_kp.has_value());

    auto server_listener = TcpListener::bind("127.0.0.1", 0);
    auto proxy_listener = TcpListener::bind("127.0.0.1", 0);
    CHECK(server_listener.has_value() && proxy_listener.has_value());

    bool first_ok = false;
    bool replay_rejected = false;
    thread server_thread([&] {
        auto ch = server_listener->accept_secure(server_kp->secret_key.as_span());
        if (!ch) return;
        auto m1 = ch->receive();
        first_ok = m1.has_value() && m1->to_string() == "cmd:deploy";
        auto m2 = ch->receive();
        replay_rejected = !m2.has_value();
    });

    thread proxy_thread([&] {
        auto c2p = proxy_listener->accept_raw();
        auto p2s = connect_tcp_raw("127.0.0.1", server_listener->local_port());
        if (!c2p || !p2s) return;
        forward_frame(**c2p, **p2s, false);
        forward_frame(**p2s, **c2p, false);
        vector<byte> captured;
        forward_frame(**c2p, **p2s, false, &captured);
        // Replay exact same encrypted TCP frame
        (void)(*p2s)->write_all(captured);
    });

    auto client = connect_tcp_secure("127.0.0.1", proxy_listener->local_port(), server_kp->public_key);
    CHECK(client.has_value());
    CHECK(client->send_text("cmd:deploy").has_value());

    proxy_thread.join();
    server_thread.join();
    CHECK(first_ok);
    CHECK_MESSAGE(replay_rejected, "replayed TCP frame must be rejected");
}

void test_wrong_server_key_rejected() {
    auto real_kp = mlkem1024_generate();
    auto rogue_kp = mlkem1024_generate();
    CHECK(real_kp.has_value() && rogue_kp.has_value());

    auto listener = TcpListener::bind("127.0.0.1", 0);
    CHECK(listener.has_value());

    thread server_thread([&] {
        (void)listener->accept_secure(rogue_kp->secret_key.as_span());
    });

    auto client = connect_tcp_secure("127.0.0.1", listener->local_port(), real_kp->public_key);
    CHECK_MESSAGE(!client.has_value(), "rogue server with mismatched ML-KEM key must fail handshake");
    server_thread.join();
}

void test_pipe_stream_adapter() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    auto c2s = make_shared<PipeHalf>();
    auto s2c = make_shared<PipeHalf>();
    auto client_pipe = make_unique<PipeStream>(s2c, c2s);
    auto server_pipe = make_unique<PipeStream>(c2s, s2c);

    bool server_ok = false;
    thread server_thread([&] {
        auto ch = SecureChannel::accept(move(server_pipe), kp->secret_key.as_span());
        if (!ch) return;
        auto m = ch->receive();
        if (!m || m->to_string() != "ipc:pipe-secret") return;
        if (!ch->send_text("ipc:ack")) return;
        server_ok = true;
    });

    auto client = SecureChannel::connect(move(client_pipe), kp->public_key);
    CHECK(client.has_value());
    CHECK(client->send_text("ipc:pipe-secret").has_value());
    auto reply = client->receive();
    CHECK(reply.has_value());
    CHECK(reply->to_string() == "ipc:ack");

    server_thread.join();
    CHECK(server_ok);
}

} // namespace

int main() {
    test_real_tcp_bidirectional_and_large_payload();
    test_real_tcp_mitm_tamper_rejected();
    test_real_tcp_replay_rejected();
    test_wrong_server_key_rejected();
    test_pipe_stream_adapter();
    return lzrc::test::summary("test_transport");
}
