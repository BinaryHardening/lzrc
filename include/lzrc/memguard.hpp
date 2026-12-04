#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t memguard_max_bytes = 64ULL * 1024ULL * 1024ULL;

enum class PageAccess : uint8_t {
    read_write = 0,
    read_only = 1,
    no_access = 2,
    read_execute = 3,
};

// OS-backed memory region flanked by hardware NOACCESS guard pages, locked
// against swapping (VirtualLock / mlock) and excluded from crash dumps
// (MADV_DONTDUMP on Linux) on a best-effort basis.
class GuardedBuffer {
public:
    GuardedBuffer() = default;
    GuardedBuffer(const GuardedBuffer&) = delete;
    GuardedBuffer& operator=(const GuardedBuffer&) = delete;
    GuardedBuffer(GuardedBuffer&& other) noexcept;
    GuardedBuffer& operator=(GuardedBuffer&& other) noexcept;
    ~GuardedBuffer();

    [[nodiscard]] static Result<GuardedBuffer> allocate(size_t size);

    [[nodiscard]] Result<void> protect_noaccess() noexcept;
    [[nodiscard]] Result<void> protect_readonly() noexcept;
    [[nodiscard]] Result<void> protect_readwrite() noexcept;
    [[nodiscard]] Result<void> protect_executable() noexcept;

    [[nodiscard]] byte* data() noexcept { return data_; }
    [[nodiscard]] const byte* data() const noexcept { return data_; }
    [[nodiscard]] size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0 || data_ == nullptr; }
    [[nodiscard]] bool is_locked() const noexcept { return locked_; }
    [[nodiscard]] PageAccess access_mode() const noexcept { return access_; }

    [[nodiscard]] span<byte> as_span() noexcept { return span<byte>(data_, size_); }
    [[nodiscard]] span<const byte> as_span() const noexcept { return span<const byte>(data_, size_); }

private:
    void release() noexcept;

    void* mapping_base_{nullptr};
    size_t mapping_size_{0};
    byte* data_{nullptr};
    size_t data_region_size_{0};
    size_t size_{0};
    size_t page_size_{0};
    bool locked_{false};
    PageAccess access_{PageAccess::read_write};
};

// Keeps sensitive material encrypted in RAM at rest using ChaCha20-Poly1305
// with an ephemeral 256-bit key stored in a PAGE_NOACCESS / PROT_NONE
// GuardedBuffer. Plaintext is only materialized inside a temporary locked
// GuardedBuffer during scoped_access() and wiped immediately on exit.
class SealedMemory {
public:
    SealedMemory() = default;
    SealedMemory(const SealedMemory&) = delete;
    SealedMemory& operator=(const SealedMemory&) = delete;
    SealedMemory(SealedMemory&&) noexcept = default;
    SealedMemory& operator=(SealedMemory&&) noexcept = default;

    [[nodiscard]] static Result<SealedMemory> create(span<const byte> plaintext);

    // Decrypts into a temporary GuardedBuffer, invokes fn(plaintext), and wipes
    // the buffer on exit (including if fn throws).
    [[nodiscard]] Result<void> scoped_access(const function<void(span<const byte>)>& fn);

    // Re-encrypts the stored secret under a fresh ephemeral key and nonce.
    [[nodiscard]] Result<void> rotate_key();

    [[nodiscard]] size_t size() const noexcept { return plaintext_size_; }
    [[nodiscard]] bool empty() const noexcept { return plaintext_size_ == 0; }
    [[nodiscard]] span<const byte> ciphertext_view() const noexcept { return ciphertext_.as_span(); }

private:
    GuardedBuffer key_guard_{};
    array<byte, 12> nonce_{};
    SecureVector ciphertext_{};
    size_t plaintext_size_{0};
};

} // namespace lzrc
