#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"
#include "lzrc/session.hpp"

namespace lzrc {

using namespace std;

inline constexpr uint32_t transport_default_max_frame_bytes = 4 * 1024 * 1024;
inline constexpr uint32_t transport_default_io_timeout_ms = 30000;

// Abstract byte-stream transport for pipes, sockets, IPC channels, or custom I/O.
// Implementations must read/write all requested bytes or return an io_error.
class ByteStream {
public:
    virtual ~ByteStream() = default;
    [[nodiscard]] virtual Result<void> read_exact(span<byte> buffer) = 0;
    [[nodiscard]] virtual Result<void> write_all(span<const byte> buffer) = 0;
    virtual void close() noexcept = 0;
};

// Length-prefixed, ML-KEM-1024 mutually keyed bidirectional channel over any
// ByteStream (TCP sockets, OS pipes, Unix domain sockets, or in-memory streams).
class SecureChannel {
public:
    SecureChannel() = default;
    SecureChannel(const SecureChannel&) = delete;
    SecureChannel& operator=(const SecureChannel&) = delete;
    SecureChannel(SecureChannel&&) noexcept = default;
    SecureChannel& operator=(SecureChannel&&) noexcept = default;
    ~SecureChannel();

    // Client-side ML-KEM-1024 handshake over an already-connected ByteStream.
    [[nodiscard]] static Result<SecureChannel> connect(
        unique_ptr<ByteStream> stream,
        span<const byte> server_public_key,
        uint32_t max_frame_bytes = transport_default_max_frame_bytes);

    // Server-side ML-KEM-1024 handshake over an accepted ByteStream.
    [[nodiscard]] static Result<SecureChannel> accept(
        unique_ptr<ByteStream> stream,
        span<const byte> server_secret_key,
        uint32_t max_frame_bytes = transport_default_max_frame_bytes);

    [[nodiscard]] Result<void> send(span<const byte> plaintext);
    [[nodiscard]] Result<void> send_text(string_view text);
    [[nodiscard]] Result<SecureVector> receive();

    void close() noexcept;
    [[nodiscard]] bool is_open() const noexcept { return stream_ != nullptr && session_.established(); }

private:
    SecureChannel(unique_ptr<ByteStream> stream, Session session, uint32_t max_frame_bytes);

    [[nodiscard]] Result<void> write_frame(span<const byte> payload);
    [[nodiscard]] Result<SecureVector> read_frame();

    unique_ptr<ByteStream> stream_{};
    Session session_{};
    uint32_t max_frame_bytes_{transport_default_max_frame_bytes};
};

// Cross-platform TCP listener (Winsock2 on Windows, POSIX sockets on Linux/macOS)
// that accepts connections and immediately establishes a post-quantum SecureChannel.
class TcpListener {
public:
    TcpListener() = default;
    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;
    TcpListener(TcpListener&& other) noexcept;
    TcpListener& operator=(TcpListener&& other) noexcept;
    ~TcpListener();

    // Binds to IPv4 address (e.g. "127.0.0.1" or "0.0.0.0") and port (0 = ephemeral).
    [[nodiscard]] static Result<TcpListener> bind(string_view host, uint16_t port);

    [[nodiscard]] uint16_t local_port() const noexcept { return port_; }

    // Accepts a raw TCP connection (useful for proxies or custom framing).
    [[nodiscard]] Result<unique_ptr<ByteStream>> accept_raw(
        uint32_t io_timeout_ms = transport_default_io_timeout_ms);

    // Accepts a TCP connection and completes the server-side ML-KEM-1024 handshake.
    [[nodiscard]] Result<SecureChannel> accept_secure(
        span<const byte> server_secret_key,
        uint32_t max_frame_bytes = transport_default_max_frame_bytes,
        uint32_t io_timeout_ms = transport_default_io_timeout_ms);

    void close() noexcept;

private:
    uintptr_t socket_{~uintptr_t{0}};
    uint16_t port_{0};
};

// Connects to an IPv4 TCP endpoint and returns a raw ByteStream.
[[nodiscard]] Result<unique_ptr<ByteStream>> connect_tcp_raw(
    string_view host,
    uint16_t port,
    uint32_t io_timeout_ms = transport_default_io_timeout_ms);

// Connects to an IPv4 TCP endpoint and completes the client-side ML-KEM-1024 handshake.
[[nodiscard]] Result<SecureChannel> connect_tcp_secure(
    string_view host,
    uint16_t port,
    span<const byte> server_public_key,
    uint32_t max_frame_bytes = transport_default_max_frame_bytes,
    uint32_t io_timeout_ms = transport_default_io_timeout_ms);

} // namespace lzrc
