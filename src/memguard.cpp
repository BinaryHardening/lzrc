#include "lzrc/memguard.hpp"

#include <cstring>
#include <utility>

#include "lzrc/crypto.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace lzrc {

using namespace std;

namespace {

size_t os_page_size() noexcept {
#if defined(_WIN32)
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return si.dwPageSize > 0 ? static_cast<size_t>(si.dwPageSize) : 4096U;
#else
    const long ps = sysconf(_SC_PAGESIZE);
    return ps > 0 ? static_cast<size_t>(ps) : 4096U;
#endif
}

size_t round_up_page(size_t value, size_t page_size) noexcept {
    return ((value + page_size - 1U) / page_size) * page_size;
}

bool set_os_protect(void* addr, size_t length, PageAccess mode) noexcept {
#if defined(_WIN32)
    DWORD prot = PAGE_READWRITE;
    if (mode == PageAccess::read_only) {
        prot = PAGE_READONLY;
    } else if (mode == PageAccess::no_access) {
        prot = PAGE_NOACCESS;
    } else if (mode == PageAccess::read_execute) {
        prot = PAGE_EXECUTE_READ;
    }
    DWORD old_prot = 0;
    return VirtualProtect(addr, length, prot, &old_prot) != 0;
#else
    int prot = PROT_READ | PROT_WRITE;
    if (mode == PageAccess::read_only) {
        prot = PROT_READ;
    } else if (mode == PageAccess::no_access) {
        prot = PROT_NONE;
    } else if (mode == PageAccess::read_execute) {
        prot = PROT_READ | PROT_EXEC;
    }
    return mprotect(addr, length, prot) == 0;
#endif
}

struct ScopeReprotectNoAccess {
    GuardedBuffer& buf;
    ~ScopeReprotectNoAccess() {
        (void)buf.protect_noaccess();
    }
};

constexpr string_view sealed_mem_aad = "LZRC-MEMGUARD/v1/ram-seal";

span<const byte> aad_bytes() noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(sealed_mem_aad.data()),
                            sealed_mem_aad.size());
}

} // namespace

GuardedBuffer::GuardedBuffer(GuardedBuffer&& other) noexcept
    : mapping_base_(other.mapping_base_),
      mapping_size_(other.mapping_size_),
      data_(other.data_),
      data_region_size_(other.data_region_size_),
      size_(other.size_),
      page_size_(other.page_size_),
      locked_(other.locked_),
      access_(other.access_) {
    other.mapping_base_ = nullptr;
    other.mapping_size_ = 0;
    other.data_ = nullptr;
    other.data_region_size_ = 0;
    other.size_ = 0;
    other.page_size_ = 0;
    other.locked_ = false;
    other.access_ = PageAccess::read_write;
}

GuardedBuffer& GuardedBuffer::operator=(GuardedBuffer&& other) noexcept {
    if (this != &other) {
        release();
        mapping_base_ = other.mapping_base_;
        mapping_size_ = other.mapping_size_;
        data_ = other.data_;
        data_region_size_ = other.data_region_size_;
        size_ = other.size_;
        page_size_ = other.page_size_;
        locked_ = other.locked_;
        access_ = other.access_;
        other.mapping_base_ = nullptr;
        other.mapping_size_ = 0;
        other.data_ = nullptr;
        other.data_region_size_ = 0;
        other.size_ = 0;
        other.page_size_ = 0;
        other.locked_ = false;
        other.access_ = PageAccess::read_write;
    }
    return *this;
}

GuardedBuffer::~GuardedBuffer() {
    release();
}

Result<GuardedBuffer> GuardedBuffer::allocate(size_t size) {
    if (size == 0 || size > memguard_max_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "GuardedBuffer size must be between 1 byte and 64 MiB"));
    }

    const size_t ps = os_page_size();
    const size_t data_pages = round_up_page(size, ps);
    const size_t total = ps + data_pages + ps;

#if defined(_WIN32)
    void* base = VirtualAlloc(nullptr, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (base == nullptr) {
        return unexpected(Error(ErrorCode::internal_error, "VirtualAlloc failed for GuardedBuffer"));
    }
#else
    void* base = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        return unexpected(Error(ErrorCode::internal_error, "mmap failed for GuardedBuffer"));
    }
#endif

    auto* raw = static_cast<byte*>(base);
    byte* data_ptr = raw + ps;
    byte* trailing_guard = data_ptr + data_pages;

    if (!set_os_protect(raw, ps, PageAccess::no_access) ||
        !set_os_protect(trailing_guard, ps, PageAccess::no_access)) {
#if defined(_WIN32)
        VirtualFree(base, 0, MEM_RELEASE);
#else
        munmap(base, total);
#endif
        return unexpected(Error(ErrorCode::internal_error, "failed to arm guard pages"));
    }

    bool locked = false;
#if defined(_WIN32)
    locked = (VirtualLock(data_ptr, data_pages) != 0);
#else
    locked = (mlock(data_ptr, data_pages) == 0);
#if defined(MADV_DONTDUMP)
    (void)madvise(data_ptr, data_pages, MADV_DONTDUMP);
#endif
#endif

    secure_zero(data_ptr, data_pages);

    GuardedBuffer buf;
    buf.mapping_base_ = base;
    buf.mapping_size_ = total;
    buf.data_ = data_ptr;
    buf.data_region_size_ = data_pages;
    buf.size_ = size;
    buf.page_size_ = ps;
    buf.locked_ = locked;
    buf.access_ = PageAccess::read_write;
    return buf;
}

Result<void> GuardedBuffer::protect_noaccess() noexcept {
    if (data_ == nullptr) {
        return {};
    }
    if (!set_os_protect(data_, data_region_size_, PageAccess::no_access)) {
        return unexpected(Error(ErrorCode::internal_error, "failed to set NOACCESS page protection"));
    }
    access_ = PageAccess::no_access;
    return {};
}

Result<void> GuardedBuffer::protect_readonly() noexcept {
    if (data_ == nullptr) {
        return {};
    }
    if (!set_os_protect(data_, data_region_size_, PageAccess::read_only)) {
        return unexpected(Error(ErrorCode::internal_error, "failed to set READONLY page protection"));
    }
    access_ = PageAccess::read_only;
    return {};
}

Result<void> GuardedBuffer::protect_readwrite() noexcept {
    if (data_ == nullptr) {
        return {};
    }
    if (!set_os_protect(data_, data_region_size_, PageAccess::read_write)) {
        return unexpected(Error(ErrorCode::internal_error, "failed to set READWRITE page protection"));
    }
    access_ = PageAccess::read_write;
    return {};
}

Result<void> GuardedBuffer::protect_executable() noexcept {
    if (data_ == nullptr) {
        return {};
    }
    if (!set_os_protect(data_, data_region_size_, PageAccess::read_execute)) {
        return unexpected(Error(ErrorCode::internal_error, "failed to set READ_EXECUTE page protection"));
    }
    access_ = PageAccess::read_execute;
    return {};
}

void GuardedBuffer::release() noexcept {
    if (mapping_base_ == nullptr) {
        return;
    }
    if (data_ != nullptr && data_region_size_ > 0) {
        if (access_ != PageAccess::read_write) {
            (void)set_os_protect(data_, data_region_size_, PageAccess::read_write);
        }
        secure_zero(data_, data_region_size_);
        if (locked_) {
#if defined(_WIN32)
            (void)VirtualUnlock(data_, data_region_size_);
#else
            (void)munlock(data_, data_region_size_);
#endif
        }
    }
#if defined(_WIN32)
    (void)VirtualFree(mapping_base_, 0, MEM_RELEASE);
#else
    (void)munmap(mapping_base_, mapping_size_);
#endif
    mapping_base_ = nullptr;
    mapping_size_ = 0;
    data_ = nullptr;
    data_region_size_ = 0;
    size_ = 0;
    page_size_ = 0;
    locked_ = false;
    access_ = PageAccess::read_write;
}

Result<SealedMemory> SealedMemory::create(span<const byte> plaintext) {
    if (plaintext.empty() || plaintext.size() > memguard_max_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "SealedMemory plaintext must be between 1 byte and 64 MiB"));
    }

    auto key_buf = GuardedBuffer::allocate(32);
    if (!key_buf) return unexpected(key_buf.error());
    auto rng_key = random_fill(key_buf->as_span());
    if (!rng_key) return unexpected(rng_key.error());

    array<byte, 12> nonce{};
    auto rng_nonce = random_fill(nonce);
    if (!rng_nonce) return unexpected(rng_nonce.error());

    auto sealed = aead_seal(key_buf->as_span(), nonce, aad_bytes(), plaintext);
    if (!sealed) return unexpected(sealed.error());

    auto lock_res = key_buf->protect_noaccess();
    if (!lock_res) return unexpected(lock_res.error());

    SealedMemory mem;
    mem.key_guard_ = move(*key_buf);
    mem.nonce_ = nonce;
    mem.ciphertext_ = move(*sealed);
    mem.plaintext_size_ = plaintext.size();
    return mem;
}

Result<void> SealedMemory::scoped_access(const function<void(span<const byte>)>& fn) {
    if (plaintext_size_ == 0 || key_guard_.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "SealedMemory is empty"));
    }
    if (!fn) {
        return unexpected(Error(ErrorCode::invalid_argument, "scoped_access callback is null"));
    }

    auto unlock = key_guard_.protect_readonly();
    if (!unlock) return unexpected(unlock.error());
    ScopeReprotectNoAccess re_lock{key_guard_};

    auto opened = aead_open(key_guard_.as_span(), nonce_, aad_bytes(), ciphertext_.as_span());
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "SealedMemory integrity check failed (RAM tampering detected)"));
    }

    auto plain_guard = GuardedBuffer::allocate(opened->size());
    if (!plain_guard) return unexpected(plain_guard.error());
    memcpy(plain_guard->data(), opened->data(), opened->size());
    opened->clear();

    (void)plain_guard->protect_readonly();
    fn(plain_guard->as_span());
    return {};
}

Result<void> SealedMemory::rotate_key() {
    if (plaintext_size_ == 0 || key_guard_.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "SealedMemory is empty"));
    }

    SecureVector recovered;
    auto access_res = scoped_access([&](span<const byte> pt) {
        recovered.assign(pt);
    });
    if (!access_res) return unexpected(access_res.error());

    auto rotated = SealedMemory::create(recovered.as_span());
    recovered.clear();
    if (!rotated) return unexpected(rotated.error());

    *this = move(*rotated);
    return {};
}

} // namespace lzrc
