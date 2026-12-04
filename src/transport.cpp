#include "lzrc/transport.hpp"

#include <cstring>
#include <mutex>

#include "format.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace lzrc {

using namespace std;

namespace {

constexpr uintptr_t kInvalidSocket = ~uintptr_t{0};

#if defined(_WIN32)
using NativeSocket = SOCKET;
NativeSocket to_native(uintptr_t s) noexcept { return static_cast<NativeSocket>(s); }
uintptr_t from_native(NativeSocket s) noexcept {
    return s == INVALID_SOCKET ? kInvalidSocket : static_cast<uintptr_t>(s);
}
void close_native(uintptr_t& s) noexcept {
    if (s != kInvalidSocket) {
        closesocket(to_native(s));
        s = kInvalidSocket;
    }
}
bool ensure_sockets_init() {
    static once_flag flag;
    static bool ok = false;
    call_once(flag, [] {
        WSADATA data{};
        ok = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
    });
    return ok;
}
#else
using NativeSocket = int;
NativeSocket to_native(uintptr_t s) noexcept { return static_cast<NativeSocket>(s); }
uintptr_t from_native(NativeSocket s) noexcept {
    return s < 0 ? kInvalidSocket : static_cast<uintptr_t>(s);
}
void close_native(uintptr_t& s) noexcept {
    if (s != kInvalidSocket) {
        ::close(to_native(s));
        s = kInvalidSocket;
    }
}
bool ensure_sockets_init() { return true; }
#endif

class TcpByteStream final : public ByteStream {
public:
    explicit TcpByteStream(uintptr_t sock) noexcept : socket_(sock) {}
    ~TcpByteStream() override { close(); }

    Result<void> read_exact(span<byte> buffer) override {
        size_t total = 0;
        while (total < buffer.size()) {
            if (socket_ == kInvalidSocket) {
                return unexpected(Error(ErrorCode::io_error, "socket is closed"));
            }
            const size_t remaining = buffer.size() - total;
            const int chunk = remaining > 0x40000000U ? 0x40000000 : static_cast<int>(remaining);
            const auto received = ::recv(to_native(socket_),
                                         reinterpret_cast<char*>(buffer.data() + total),
                                         chunk,
                                         0);
            if (received == 0) {
                return unexpected(Error(ErrorCode::io_error, "peer closed connection"));
            }
            if (received < 0) {
#if !defined(_WIN32)
                if (errno == EINTR) continue;
#endif
                return unexpected(Error(ErrorCode::io_error, "socket recv failed"));
            }
            total += static_cast<size_t>(received);
        }
        return {};
    }

    Result<void> write_all(span<const byte> buffer) override {
        size_t total = 0;
        while (total < buffer.size()) {
            if (socket_ == kInvalidSocket) {
                return unexpected(Error(ErrorCode::io_error, "socket is closed"));
            }
            const size_t remaining = buffer.size() - total;
            const int chunk = remaining > 0x40000000U ? 0x40000000 : static_cast<int>(remaining);
            const auto sent = ::send(to_native(socket_),
                                     reinterpret_cast<const char*>(buffer.data() + total),
                                     chunk,
                                     0);
            if (sent <= 0) {
#if !defined(_WIN32)
                if (sent < 0 && errno == EINTR) continue;
#endif
                return unexpected(Error(ErrorCode::io_error, "socket send failed"));
            }
            total += static_cast<size_t>(sent);
        }
        return {};
    }

    void close() noexcept override { close_native(socket_); }

private:
    uintptr_t socket_{kInvalidSocket};
};

Result<void> write_frame_to(ByteStream& stream, span<const byte> payload, uint32_t max_bytes) {
    if (payload.size() > max_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "frame exceeds maximum size"));
    }
    byte header[4];
    detail::put_u32(header, static_cast<uint32_t>(payload.size()));
    auto hdr = stream.write_all(span<const byte>(header, sizeof(header)));
    if (!hdr) return hdr;
    if (!payload.empty()) {
        return stream.write_all(payload);
    }
    return {};
}

Result<SecureVector> read_frame_from(ByteStream& stream, uint32_t max_bytes) {
    byte header[4];
    auto hdr = stream.read_exact(span<byte>(header, sizeof(header)));
    if (!hdr) return unexpected(hdr.error());
    const uint32_t length = detail::get_u32(header);
    if (length > max_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "incoming frame exceeds limit"));
    }
    SecureVector frame(length);
    if (length != 0) {
        auto body = stream.read_exact(frame.as_span());
        if (!body) return unexpected(body.error());
    }
    return frame;
}

} // namespace

SecureChannel::SecureChannel(unique_ptr<ByteStream> stream,
                             Session session,
                             uint32_t max_frame_bytes)
    : stream_(move(stream)), session_(move(session)), max_frame_bytes_(max_frame_bytes) {}

SecureChannel::~SecureChannel() { close(); }

void SecureChannel::close() noexcept {
    if (stream_) {
        stream_->close();
        stream_.reset();
    }
}

Result<SecureChannel> SecureChannel::connect(unique_ptr<ByteStream> stream,
                                             span<const byte> server_public_key,
                                             uint32_t max_frame_bytes) {
    if (!stream || max_frame_bytes < session_hello_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid stream or max_frame_bytes"));
    }
    auto offer = SessionFactory::initiate(server_public_key);
    if (!offer) return unexpected(offer.error());

    auto sent = write_frame_to(*stream, offer->hello.as_span(), max_frame_bytes);
    if (!sent) return unexpected(sent.error());

    auto reply = read_frame_from(*stream, max_frame_bytes);
    if (!reply) return unexpected(reply.error());

    auto finished = offer->session.finish(reply->as_span());
    if (!finished) return unexpected(finished.error());

    return SecureChannel(move(stream), move(offer->session), max_frame_bytes);
}

Result<SecureChannel> SecureChannel::accept(unique_ptr<ByteStream> stream,
                                            span<const byte> server_secret_key,
                                            uint32_t max_frame_bytes) {
    if (!stream || max_frame_bytes < session_hello_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid stream or max_frame_bytes"));
    }
    auto hello = read_frame_from(*stream, max_frame_bytes);
    if (!hello) return unexpected(hello.error());

    auto accepted = SessionFactory::accept(server_secret_key, hello->as_span());
    if (!accepted) return unexpected(accepted.error());

    auto sent = write_frame_to(*stream, accepted->reply.as_span(), max_frame_bytes);
    if (!sent) return unexpected(sent.error());

    return SecureChannel(move(stream), move(accepted->session), max_frame_bytes);
}

Result<void> SecureChannel::write_frame(span<const byte> payload) {
    if (!stream_) {
        return unexpected(Error(ErrorCode::io_error, "channel is closed"));
    }
    return write_frame_to(*stream_, payload, max_frame_bytes_);
}

Result<SecureVector> SecureChannel::read_frame() {
    if (!stream_) {
        return unexpected(Error(ErrorCode::io_error, "channel is closed"));
    }
    return read_frame_from(*stream_, max_frame_bytes_);
}

Result<void> SecureChannel::send(span<const byte> plaintext) {
    if (!is_open()) {
        return unexpected(Error(ErrorCode::io_error, "channel is not open"));
    }
    auto record = session_.send(plaintext);
    if (!record) return unexpected(record.error());
    return write_frame(record->as_span());
}

Result<void> SecureChannel::send_text(string_view text) {
    return send(span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size()));
}

Result<SecureVector> SecureChannel::receive() {
    if (!is_open()) {
        return unexpected(Error(ErrorCode::io_error, "channel is not open"));
    }
    auto record = read_frame();
    if (!record) return unexpected(record.error());
    return session_.receive(record->as_span());
}

TcpListener::TcpListener(TcpListener&& other) noexcept
    : socket_(other.socket_), port_(other.port_) {
    other.socket_ = kInvalidSocket;
    other.port_ = 0;
}

TcpListener& TcpListener::operator=(TcpListener&& other) noexcept {
    if (this != &other) {
        close();
        socket_ = other.socket_;
        port_ = other.port_;
        other.socket_ = kInvalidSocket;
        other.port_ = 0;
    }
    return *this;
}

TcpListener::~TcpListener() { close(); }

void TcpListener::close() noexcept {
    close_native(socket_);
    port_ = 0;
}

Result<TcpListener> TcpListener::bind(string_view host, uint16_t port) {
    if (!ensure_sockets_init()) {
        return unexpected(Error(ErrorCode::io_error, "failed to initialize network stack"));
    }
    const string host_str(host);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host_str.c_str(), &addr.sin_addr) != 1) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid IPv4 bind address"));
    }

    uintptr_t sock = from_native(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sock == kInvalidSocket) {
        return unexpected(Error(ErrorCode::io_error, "socket creation failed"));
    }

    int reuse = 1;
    setsockopt(to_native(sock), SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    if (::bind(to_native(sock), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_native(sock);
        return unexpected(Error(ErrorCode::io_error, "socket bind failed"));
    }
    if (::listen(to_native(sock), 16) != 0) {
        close_native(sock);
        return unexpected(Error(ErrorCode::io_error, "socket listen failed"));
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (::getsockname(to_native(sock), reinterpret_cast<sockaddr*>(&bound), &len) != 0) {
        close_native(sock);
        return unexpected(Error(ErrorCode::io_error, "getsockname failed"));
    }

    TcpListener listener;
    listener.socket_ = sock;
    listener.port_ = ntohs(bound.sin_port);
    return listener;
}

void apply_socket_timeouts(uintptr_t sock, uint32_t timeout_ms) noexcept {
    if (sock == kInvalidSocket || timeout_ms == 0) {
        return;
    }
#if defined(_WIN32)
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(to_native(sock), SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(to_native(sock), SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout_ms / 1000U);
    tv.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000U) * 1000U);
    setsockopt(to_native(sock), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(to_native(sock), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

Result<unique_ptr<ByteStream>> TcpListener::accept_raw(uint32_t io_timeout_ms) {
    if (socket_ == kInvalidSocket) {
        return unexpected(Error(ErrorCode::io_error, "listener is closed"));
    }
    uintptr_t client = from_native(::accept(to_native(socket_), nullptr, nullptr));
    if (client == kInvalidSocket) {
        return unexpected(Error(ErrorCode::io_error, "socket accept failed"));
    }
    int nodelay = 1;
    setsockopt(to_native(client), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    apply_socket_timeouts(client, io_timeout_ms);
    return make_unique<TcpByteStream>(client);
}

Result<SecureChannel> TcpListener::accept_secure(span<const byte> server_secret_key,
                                                 uint32_t max_frame_bytes,
                                                 uint32_t io_timeout_ms) {
    auto raw = accept_raw(io_timeout_ms);
    if (!raw) return unexpected(raw.error());
    return SecureChannel::accept(move(*raw), server_secret_key, max_frame_bytes);
}

Result<unique_ptr<ByteStream>> connect_tcp_raw(string_view host, uint16_t port, uint32_t io_timeout_ms) {
    if (!ensure_sockets_init()) {
        return unexpected(Error(ErrorCode::io_error, "failed to initialize network stack"));
    }
    const string host_str(host);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host_str.c_str(), &addr.sin_addr) != 1) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid IPv4 host address"));
    }
    uintptr_t sock = from_native(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sock == kInvalidSocket) {
        return unexpected(Error(ErrorCode::io_error, "socket creation failed"));
    }
    apply_socket_timeouts(sock, io_timeout_ms);
    if (::connect(to_native(sock), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_native(sock);
        return unexpected(Error(ErrorCode::io_error, "TCP connect failed"));
    }
    int nodelay = 1;
    setsockopt(to_native(sock), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    return make_unique<TcpByteStream>(sock);
}

Result<SecureChannel> connect_tcp_secure(string_view host,
                                         uint16_t port,
                                         span<const byte> server_public_key,
                                         uint32_t max_frame_bytes,
                                         uint32_t io_timeout_ms) {
    auto raw = connect_tcp_raw(host, port, io_timeout_ms);
    if (!raw) return unexpected(raw.error());
    return SecureChannel::connect(move(*raw), server_public_key, max_frame_bytes);
}

} // namespace lzrc
