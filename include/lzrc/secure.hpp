#pragma once

#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace lzrc {

using namespace std;

// A compiler-resistant zeroization helper. The volatile access prevents the
// compiler from removing the write when the object is about to be destroyed.
inline void secure_zero(void* pointer, size_t length) noexcept {
    if (pointer == nullptr || length == 0) {
        return;
    }
    volatile unsigned char* bytes = static_cast<volatile unsigned char*>(pointer);
    while (length-- > 0) {
        *bytes++ = 0;
    }
}

[[nodiscard]] inline bool constant_time_equal(span<const byte> left, span<const byte> right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    unsigned char difference = 0;
    for (size_t index = 0; index < left.size(); ++index) {
        difference |= static_cast<unsigned char>(left[index] ^ right[index]);
    }
    return difference == 0;
}

template <size_t N>
class SecureArray {
public:
    SecureArray() { values_.fill(byte{0}); }

    explicit SecureArray(const array<byte, N>& values) : values_(values) {}

    SecureArray(const SecureArray& other) : values_(other.values_) {}

    SecureArray& operator=(const SecureArray& other) {
        if (this != &other) {
            values_ = other.values_;
        }
        return *this;
    }

    SecureArray(SecureArray&& other) noexcept : values_(other.values_) {
        other.values_.fill(byte{0});
    }

    SecureArray& operator=(SecureArray&& other) noexcept {
        if (this != &other) {
            secure_zero(values_.data(), N);
            values_ = other.values_;
            other.values_.fill(byte{0});
        }
        return *this;
    }

    ~SecureArray() { secure_zero(values_.data(), N); }

    [[nodiscard]] byte* data() noexcept { return values_.data(); }
    [[nodiscard]] const byte* data() const noexcept { return values_.data(); }
    [[nodiscard]] static constexpr size_t size() noexcept { return N; }

    [[nodiscard]] byte& operator[](size_t index) noexcept { return values_[index]; }
    [[nodiscard]] const byte& operator[](size_t index) const noexcept { return values_[index]; }

    [[nodiscard]] span<byte, N> as_span() noexcept { return span<byte, N>(values_); }
    [[nodiscard]] span<const byte, N> as_span() const noexcept { return span<const byte, N>(values_); }

    [[nodiscard]] array<byte, N>& raw() noexcept { return values_; }
    [[nodiscard]] const array<byte, N>& raw() const noexcept { return values_; }

private:
    array<byte, N> values_{};
};

// A byte vector that zeroizes its storage on destruction and on reallocation.
// It deliberately does not expose iterators or references that could outlive a
// resize, because those are the usual ways secret material escapes a buffer.
class SecureVector {
public:
    SecureVector() = default;

    explicit SecureVector(size_t size) { resize(size); }

    explicit SecureVector(span<const byte> input) { append(input); }

    SecureVector(const SecureVector& other) { append(other.as_span()); }

    SecureVector& operator=(const SecureVector& other) {
        if (this != &other) {
            assign(other.as_span());
        }
        return *this;
    }

    SecureVector(SecureVector&& other) noexcept
        : data_(other.data_), size_(other.size_), capacity_(other.capacity_) {
        other.data_ = nullptr;
        other.size_ = 0;
        other.capacity_ = 0;
    }

    SecureVector& operator=(SecureVector&& other) noexcept {
        if (this != &other) {
            release();
            data_ = other.data_;
            size_ = other.size_;
            capacity_ = other.capacity_;
            other.data_ = nullptr;
            other.size_ = 0;
            other.capacity_ = 0;
        }
        return *this;
    }

    ~SecureVector() { release(); }

    void assign(span<const byte> input) {
        resize(input.size());
        if (!input.empty()) {
            memcpy(data_, input.data(), input.size());
        }
    }

    void resize(size_t size) {
        if (size > capacity_) {
            grow(size);
        } else if (size < size_) {
            secure_zero(data_ + size, size_ - size);
        } else if (size > size_) {
            secure_zero(data_ + size_, size - size_);
        }
        size_ = size;
    }

    void clear() noexcept {
        if (data_ != nullptr && size_ != 0) {
            secure_zero(data_, size_);
        }
        size_ = 0;
    }

    void append(span<const byte> input) {
        if (input.empty()) {
            return;
        }
        const size_t old_size = size_;
        resize(old_size + input.size());
        memcpy(data_ + old_size, input.data(), input.size());
    }

    void push_back(byte value) {
        if (size_ == capacity_) {
            grow(size_ + 1);
        }
        data_[size_++] = value;
    }

    [[nodiscard]] byte* data() noexcept { return data_; }
    [[nodiscard]] const byte* data() const noexcept { return data_; }
    [[nodiscard]] size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }

    [[nodiscard]] span<byte> as_span() noexcept { return span<byte>(data_, size_); }
    [[nodiscard]] span<const byte> as_span() const noexcept { return span<const byte>(data_, size_); }

    [[nodiscard]] string to_string() const { return string(reinterpret_cast<const char*>(data_), size_); }

private:
    void grow(size_t needed) {
        size_t next = capacity_ == 0 ? 64 : capacity_;
        while (next < needed) {
            if (next > (static_cast<size_t>(-1) / 2)) {
                next = needed;
                break;
            }
            next *= 2;
        }
        byte* replacement = new byte[next]{};
        if (size_ != 0) {
            memcpy(replacement, data_, size_);
        }
        if (data_ != nullptr) {
            secure_zero(data_, capacity_);
            delete[] data_;
        }
        data_ = replacement;
        capacity_ = next;
    }

    void release() noexcept {
        if (data_ != nullptr) {
            secure_zero(data_, capacity_);
            delete[] data_;
        }
        data_ = nullptr;
        size_ = 0;
        capacity_ = 0;
    }

    byte* data_{nullptr};
    size_t size_{0};
    size_t capacity_{0};
};

} // namespace lzrc
