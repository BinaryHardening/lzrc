#include "lzrc/crypto.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string_view>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#endif

namespace lzrc {

using namespace std;

namespace {

using AeadTag = array<byte, 16>;

constexpr uint32_t sha256_constants[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
    0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
    0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
    0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

constexpr uint32_t rotate_right(uint32_t value, unsigned count) noexcept {
    return (value >> count) | (value << (32U - count));
}

uint32_t load_be32(const byte* input) noexcept {
    return (static_cast<uint32_t>(input[0]) << 24) |
           (static_cast<uint32_t>(input[1]) << 16) |
           (static_cast<uint32_t>(input[2]) << 8) |
           static_cast<uint32_t>(input[3]);
}

void store_be32(byte* output, uint32_t value) noexcept {
    output[0] = static_cast<byte>((value >> 24) & 0xffU);
    output[1] = static_cast<byte>((value >> 16) & 0xffU);
    output[2] = static_cast<byte>((value >> 8) & 0xffU);
    output[3] = static_cast<byte>(value & 0xffU);
}

uint32_t load_le32(const byte* input) noexcept {
    return static_cast<uint32_t>(input[0]) |
           (static_cast<uint32_t>(input[1]) << 8) |
           (static_cast<uint32_t>(input[2]) << 16) |
           (static_cast<uint32_t>(input[3]) << 24);
}

void store_le32(byte* output, uint32_t value) noexcept {
    output[0] = static_cast<byte>(value & 0xffU);
    output[1] = static_cast<byte>((value >> 8) & 0xffU);
    output[2] = static_cast<byte>((value >> 16) & 0xffU);
    output[3] = static_cast<byte>((value >> 24) & 0xffU);
}

void store_le64(byte* output, uint64_t value) noexcept {
    for (unsigned index = 0; index < 8; ++index) {
        output[index] = static_cast<byte>((value >> (index * 8U)) & 0xffU);
    }
}

class Sha256State {
public:
    Sha256State() = default;

    void update(span<const byte> input) {
        total_length_ += input.size();
        size_t offset = 0;
        while (offset < input.size()) {
            const size_t available = 64 - buffer_length_;
            const size_t take = min(available, input.size() - offset);
            memcpy(buffer_.data() + buffer_length_, input.data() + offset, take);
            buffer_length_ += take;
            offset += take;
            if (buffer_length_ == 64) {
                compress(buffer_.data());
                buffer_length_ = 0;
            }
        }
    }

    Digest256 finish() {
        const uint64_t bit_length = total_length_ * 8;
        buffer_[buffer_length_++] = byte{0x80};
        if (buffer_length_ > 56) {
            while (buffer_length_ < 64) {
                buffer_[buffer_length_++] = byte{0};
            }
            compress(buffer_.data());
            buffer_length_ = 0;
        }
        while (buffer_length_ < 56) {
            buffer_[buffer_length_++] = byte{0};
        }
        store_be32(buffer_.data() + 56, static_cast<uint32_t>((bit_length >> 32) & 0xffffffffU));
        store_be32(buffer_.data() + 60, static_cast<uint32_t>(bit_length & 0xffffffffU));
        compress(buffer_.data());

        Digest256 digest{};
        for (size_t index = 0; index < 8; ++index) {
            store_be32(digest.data() + index * 4, state_[index]);
        }
        return digest;
    }

private:
    void compress(const byte* block) {
        uint32_t words[64]{};
        for (size_t index = 0; index < 16; ++index) {
            words[index] = load_be32(block + index * 4);
        }
        for (size_t index = 16; index < 64; ++index) {
            const uint32_t s0 = rotate_right(words[index - 15], 7) ^
                                rotate_right(words[index - 15], 18) ^
                                (words[index - 15] >> 3);
            const uint32_t s1 = rotate_right(words[index - 2], 17) ^
                                rotate_right(words[index - 2], 19) ^
                                (words[index - 2] >> 10);
            words[index] = words[index - 16] + s0 + words[index - 7] + s1;
        }

        uint32_t a = state_[0];
        uint32_t b = state_[1];
        uint32_t c = state_[2];
        uint32_t d = state_[3];
        uint32_t e = state_[4];
        uint32_t f = state_[5];
        uint32_t g = state_[6];
        uint32_t h = state_[7];

        for (size_t index = 0; index < 64; ++index) {
            const uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
            const uint32_t choice = (e & f) ^ (~e & g);
            const uint32_t temp1 = h + s1 + choice + sha256_constants[index] + words[index];
            const uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
            const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + majority;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    uint32_t state_[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    array<byte, 64> buffer_{};
    size_t buffer_length_{0};
    uint64_t total_length_{0};
};

uint32_t rotate_left(uint32_t value, unsigned count) noexcept {
    return (value << count) | (value >> (32U - count));
}

void chacha20_quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
    a += b;
    d ^= a;
    d = rotate_left(d, 16);
    c += d;
    b ^= c;
    b = rotate_left(b, 12);
    a += b;
    d ^= a;
    d = rotate_left(d, 8);
    c += d;
    b ^= c;
    b = rotate_left(b, 7);
}

void chacha20_block(span<const byte, 32> key, uint32_t counter, span<const byte, 12> nonce, byte* output) {
    uint32_t state[16]{};
    state[0] = 0x61707865U;
    state[1] = 0x3320646eU;
    state[2] = 0x79622d32U;
    state[3] = 0x6b206574U;
    for (size_t index = 0; index < 8; ++index) {
        state[4 + index] = load_le32(key.data() + index * 4);
    }
    state[12] = counter;
    for (size_t index = 0; index < 3; ++index) {
        state[13 + index] = load_le32(nonce.data() + index * 4);
    }

    uint32_t working[16]{};
    copy(begin(state), end(state), begin(working));
    for (unsigned round = 0; round < 10; ++round) {
        chacha20_quarter_round(working[0], working[4], working[8], working[12]);
        chacha20_quarter_round(working[1], working[5], working[9], working[13]);
        chacha20_quarter_round(working[2], working[6], working[10], working[14]);
        chacha20_quarter_round(working[3], working[7], working[11], working[15]);
        chacha20_quarter_round(working[0], working[5], working[10], working[15]);
        chacha20_quarter_round(working[1], working[6], working[11], working[12]);
        chacha20_quarter_round(working[2], working[7], working[8], working[13]);
        chacha20_quarter_round(working[3], working[4], working[9], working[14]);
    }
    for (size_t index = 0; index < 16; ++index) {
        store_le32(output + index * 4, working[index] + state[index]);
    }
}

SecureVector chacha20_xor(span<const byte, 32> key, uint32_t counter, span<const byte, 12> nonce, span<const byte> input) {
    SecureVector output(input.size());
    byte block[64]{};
    size_t offset = 0;
    while (offset < input.size()) {
        chacha20_block(key, counter, nonce, block);
        const size_t take = min<size_t>(64, input.size() - offset);
        for (size_t index = 0; index < take; ++index) {
            output.data()[offset + index] = input[offset + index] ^ block[index];
        }
        secure_zero(block, sizeof(block));
        ++counter;
        offset += take;
    }
    secure_zero(block, sizeof(block));
    return output;
}

class Poly1305 {
public:
    explicit Poly1305(span<const byte, 32> key) {
        const uint32_t t0 = load_le32(key.data());
        const uint32_t t1 = load_le32(key.data() + 4);
        const uint32_t t2 = load_le32(key.data() + 8);
        const uint32_t t3 = load_le32(key.data() + 12);
        r_[0] = t0 & 0x3ffffffU;
        r_[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03U;
        r_[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffU;
        r_[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffU;
        r_[4] = (t3 >> 8) & 0x00fffffU;
        pad_[0] = load_le32(key.data() + 16);
        pad_[1] = load_le32(key.data() + 20);
        pad_[2] = load_le32(key.data() + 24);
        pad_[3] = load_le32(key.data() + 28);
    }

    void update(span<const byte> input) {
        size_t offset = 0;
        while (offset < input.size()) {
            const size_t take = min<size_t>(16, input.size() - offset);
            array<byte, 16> block{};
            memcpy(block.data(), input.data() + offset, take);
            const bool full = take == 16;
            if (!full) {
                block[take] = byte{1};
            }
            process_block(block.data(), full ? (1U << 24) : 0U);
            offset += take;
        }
    }

    AeadTag finish() {
        uint32_t h0 = h_[0];
        uint32_t h1 = h_[1];
        uint32_t h2 = h_[2];
        uint32_t h3 = h_[3];
        uint32_t h4 = h_[4];

        uint32_t carry = h1 >> 26;
        h1 &= 0x3ffffffU;
        h2 += carry;
        carry = h2 >> 26;
        h2 &= 0x3ffffffU;
        h3 += carry;
        carry = h3 >> 26;
        h3 &= 0x3ffffffU;
        h4 += carry;
        carry = h4 >> 26;
        h4 &= 0x3ffffffU;
        h0 += carry * 5U;
        carry = h0 >> 26;
        h0 &= 0x3ffffffU;
        h1 += carry;

        uint32_t g0 = h0 + 5U;
        carry = g0 >> 26;
        g0 &= 0x3ffffffU;
        uint32_t g1 = h1 + carry;
        carry = g1 >> 26;
        g1 &= 0x3ffffffU;
        uint32_t g2 = h2 + carry;
        carry = g2 >> 26;
        g2 &= 0x3ffffffU;
        uint32_t g3 = h3 + carry;
        carry = g3 >> 26;
        g3 &= 0x3ffffffU;
        uint32_t g4 = h4 + carry - (1U << 26);

        const uint32_t mask = (g4 >> 31) - 1U;
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        const uint32_t inverse_mask = ~mask;
        h0 = (h0 & inverse_mask) | g0;
        h1 = (h1 & inverse_mask) | g1;
        h2 = (h2 & inverse_mask) | g2;
        h3 = (h3 & inverse_mask) | g3;
        h4 = (h4 & inverse_mask) | g4;

        uint32_t f0 = (h0 | (h1 << 26)) & 0xffffffffU;
        uint32_t f1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffU;
        uint32_t f2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffU;
        uint32_t f3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffU;

        uint64_t sum = static_cast<uint64_t>(f0) + pad_[0];
        f0 = static_cast<uint32_t>(sum);
        sum = static_cast<uint64_t>(f1) + pad_[1] + (sum >> 32);
        f1 = static_cast<uint32_t>(sum);
        sum = static_cast<uint64_t>(f2) + pad_[2] + (sum >> 32);
        f2 = static_cast<uint32_t>(sum);
        sum = static_cast<uint64_t>(f3) + pad_[3] + (sum >> 32);
        f3 = static_cast<uint32_t>(sum);

        AeadTag tag{};
        store_le32(tag.data(), f0);
        store_le32(tag.data() + 4, f1);
        store_le32(tag.data() + 8, f2);
        store_le32(tag.data() + 12, f3);
        return tag;
    }

private:
    void process_block(const byte* block, uint32_t high_bit) {
        uint32_t h0 = h_[0] + (load_le32(block) & 0x3ffffffU);
        uint32_t h1 = h_[1] + ((load_le32(block + 3) >> 2) & 0x3ffffffU);
        uint32_t h2 = h_[2] + ((load_le32(block + 6) >> 4) & 0x3ffffffU);
        uint32_t h3 = h_[3] + ((load_le32(block + 9) >> 6) & 0x3ffffffU);
        uint32_t h4 = h_[4] + ((load_le32(block + 12) >> 8) | high_bit);

        const uint64_t s1 = static_cast<uint64_t>(r_[1]) * 5U;
        const uint64_t s2 = static_cast<uint64_t>(r_[2]) * 5U;
        const uint64_t s3 = static_cast<uint64_t>(r_[3]) * 5U;
        const uint64_t s4 = static_cast<uint64_t>(r_[4]) * 5U;

        uint64_t d0 = static_cast<uint64_t>(h0) * r_[0] + static_cast<uint64_t>(h1) * s4 +
                      static_cast<uint64_t>(h2) * s3 + static_cast<uint64_t>(h3) * s2 +
                      static_cast<uint64_t>(h4) * s1;
        uint64_t d1 = static_cast<uint64_t>(h0) * r_[1] + static_cast<uint64_t>(h1) * r_[0] +
                      static_cast<uint64_t>(h2) * s4 + static_cast<uint64_t>(h3) * s3 +
                      static_cast<uint64_t>(h4) * s2;
        uint64_t d2 = static_cast<uint64_t>(h0) * r_[2] + static_cast<uint64_t>(h1) * r_[1] +
                      static_cast<uint64_t>(h2) * r_[0] + static_cast<uint64_t>(h3) * s4 +
                      static_cast<uint64_t>(h4) * s3;
        uint64_t d3 = static_cast<uint64_t>(h0) * r_[3] + static_cast<uint64_t>(h1) * r_[2] +
                      static_cast<uint64_t>(h2) * r_[1] + static_cast<uint64_t>(h3) * r_[0] +
                      static_cast<uint64_t>(h4) * s4;
        uint64_t d4 = static_cast<uint64_t>(h0) * r_[4] + static_cast<uint64_t>(h1) * r_[3] +
                      static_cast<uint64_t>(h2) * r_[2] + static_cast<uint64_t>(h3) * r_[1] +
                      static_cast<uint64_t>(h4) * r_[0];

        uint32_t carry = static_cast<uint32_t>(d0 >> 26);
        h0 = static_cast<uint32_t>(d0) & 0x3ffffffU;
        d1 += carry;
        carry = static_cast<uint32_t>(d1 >> 26);
        h1 = static_cast<uint32_t>(d1) & 0x3ffffffU;
        d2 += carry;
        carry = static_cast<uint32_t>(d2 >> 26);
        h2 = static_cast<uint32_t>(d2) & 0x3ffffffU;
        d3 += carry;
        carry = static_cast<uint32_t>(d3 >> 26);
        h3 = static_cast<uint32_t>(d3) & 0x3ffffffU;
        d4 += carry;
        carry = static_cast<uint32_t>(d4 >> 26);
        h4 = static_cast<uint32_t>(d4) & 0x3ffffffU;
        h0 += carry * 5U;
        carry = h0 >> 26;
        h0 &= 0x3ffffffU;
        h1 += carry;

        h_[0] = h0;
        h_[1] = h1;
        h_[2] = h2;
        h_[3] = h3;
        h_[4] = h4;
    }

    uint32_t r_[5]{};
    uint32_t pad_[4]{};
    uint32_t h_[5]{};
};

SecureVector build_aead_mac_input(span<const byte> associated_data, span<const byte> ciphertext) {
    const size_t aad_padding = (16 - (associated_data.size() % 16)) % 16;
    const size_t ct_padding = (16 - (ciphertext.size() % 16)) % 16;
    SecureVector mac_input(associated_data.size() + aad_padding + ciphertext.size() + ct_padding + 16);
    size_t offset = 0;
    if (!associated_data.empty()) {
        memcpy(mac_input.data() + offset, associated_data.data(), associated_data.size());
        offset += associated_data.size();
    }
    offset += aad_padding;
    if (!ciphertext.empty()) {
        memcpy(mac_input.data() + offset, ciphertext.data(), ciphertext.size());
        offset += ciphertext.size();
    }
    offset += ct_padding;
    byte lengths[16]{};
    store_le64(lengths, associated_data.size());
    store_le64(lengths + 8, ciphertext.size());
    memcpy(mac_input.data() + offset, lengths, sizeof(lengths));
    return mac_input;
}

} // namespace

Digest256 sha256(span<const byte> input) {
    Sha256State state;
    state.update(input);
    return state.finish();
}

Digest256 sha256(string_view input) {
    return sha256(span<const byte>(reinterpret_cast<const byte*>(input.data()), input.size()));
}

Digest256 hmac_sha256(span<const byte> key, span<const byte> input) {
    array<byte, 64> key_block{};
    if (key.size() > 64) {
        const Digest256 hashed_key = sha256(key);
        memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
    } else if (!key.empty()) {
        memcpy(key_block.data(), key.data(), key.size());
    }

    array<byte, 64> inner_key{};
    array<byte, 64> outer_key{};
    for (size_t index = 0; index < 64; ++index) {
        inner_key[index] = key_block[index] ^ byte{0x36};
        outer_key[index] = key_block[index] ^ byte{0x5c};
    }

    Sha256State inner;
    inner.update(inner_key);
    inner.update(input);
    const Digest256 inner_digest = inner.finish();

    Sha256State outer;
    outer.update(outer_key);
    outer.update(inner_digest);
    const Digest256 result = outer.finish();

    secure_zero(key_block.data(), key_block.size());
    secure_zero(inner_key.data(), inner_key.size());
    secure_zero(outer_key.data(), outer_key.size());
    return result;
}

SecureVector hkdf_sha256(span<const byte> input_key_material,
                         span<const byte> salt,
                         span<const byte> info,
                         size_t output_length) {
    if (output_length > 255 * 32) {
        return {};
    }
    const Digest256 extracted = hmac_sha256(salt, input_key_material);
    SecureVector output(output_length);
    Digest256 previous{};
    size_t previous_length = 0;
    size_t offset = 0;
    uint8_t counter = 1;
    while (offset < output_length) {
        SecureVector input(previous_length + info.size() + 1);
        if (previous_length != 0) {
            memcpy(input.data(), previous.data(), previous_length);
        }
        if (!info.empty()) {
            memcpy(input.data() + previous_length, info.data(), info.size());
        }
        input.data()[previous_length + info.size()] = static_cast<byte>(counter);
        previous = hmac_sha256(extracted, input.as_span());
        previous_length = previous.size();
        const size_t take = min<size_t>(previous_length, output_length - offset);
        memcpy(output.data() + offset, previous.data(), take);
        offset += take;
        ++counter;
    }
    secure_zero(previous.data(), previous.size());
    return output;
}

Result<void> random_fill(span<byte> output) {
    if (output.empty()) {
        return {};
    }
#if defined(_WIN32)
    size_t offset = 0;
    while (offset < output.size()) {
        const ULONG chunk = static_cast<ULONG>(min<size_t>(output.size() - offset, 0x40000000));
        const NTSTATUS status = BCryptGenRandom(nullptr,
                                                reinterpret_cast<PUCHAR>(output.data() + offset),
                                                chunk,
                                                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0) {
            return unexpected(Error(ErrorCode::random_failure, "BCryptGenRandom failed"));
        }
        offset += chunk;
    }
    return {};
#elif defined(__linux__)
    size_t offset = 0;
    while (offset < output.size()) {
        const ssize_t result = getrandom(output.data() + offset, output.size() - offset, 0);
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                return unexpected(Error(ErrorCode::random_failure, "getrandom and /dev/urandom failed"));
            }
            while (offset < output.size()) {
                const ssize_t fallback = read(fd, output.data() + offset, output.size() - offset);
                if (fallback < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    close(fd);
                    return unexpected(Error(ErrorCode::random_failure, "reading /dev/urandom failed"));
                }
                offset += static_cast<size_t>(fallback);
            }
            close(fd);
            return {};
        }
        offset += static_cast<size_t>(result);
    }
    return {};
#elif defined(__APPLE__)
    arc4random_buf(output.data(), output.size());
    return {};
#else
    random_device device;
    size_t offset = 0;
    while (offset < output.size()) {
        const unsigned value = device();
        const size_t take = min<size_t>(sizeof(value), output.size() - offset);
        memcpy(output.data() + offset, &value, take);
        offset += take;
    }
    return {};
#endif
}

Result<SecureVector> random_bytes(size_t length) {
    SecureVector output(length);
    auto status = random_fill(output.as_span());
    if (!status) {
        return unexpected(status.error());
    }
    return output;
}

Result<SecureVector> aead_seal(span<const byte> key,
                               span<const byte> nonce,
                               span<const byte> associated_data,
                               span<const byte> plaintext) {
    if (key.size() != 32 || nonce.size() != 12) {
        return unexpected(Error(ErrorCode::invalid_argument, "ChaCha20-Poly1305 requires a 32-byte key and a 12-byte nonce"));
    }

    byte poly_key_block[64]{};
    chacha20_block(span<const byte, 32>(key.data(), 32), 0, span<const byte, 12>(nonce.data(), 12), poly_key_block);
    span<const byte, 32> poly_key(poly_key_block, 32);

    SecureVector ciphertext = chacha20_xor(span<const byte, 32>(key.data(), 32),
                                           1,
                                           span<const byte, 12>(nonce.data(), 12),
                                           plaintext);
    SecureVector mac_input = build_aead_mac_input(associated_data, ciphertext.as_span());
    Poly1305 poly(poly_key);
    poly.update(mac_input.as_span());
    const AeadTag tag = poly.finish();

    SecureVector output(ciphertext.size() + tag.size());
    if (!ciphertext.empty()) {
        memcpy(output.data(), ciphertext.data(), ciphertext.size());
    }
    memcpy(output.data() + ciphertext.size(), tag.data(), tag.size());

    secure_zero(poly_key_block, sizeof(poly_key_block));
    return output;
}

Result<SecureVector> aead_open(span<const byte> key,
                               span<const byte> nonce,
                               span<const byte> associated_data,
                               span<const byte> sealed_data) {
    if (key.size() != 32 || nonce.size() != 12) {
        return unexpected(Error(ErrorCode::invalid_argument, "ChaCha20-Poly1305 requires a 32-byte key and a 12-byte nonce"));
    }
    if (sealed_data.size() < 16) {
        return unexpected(Error(ErrorCode::authentication_failed, "sealed data is shorter than the authentication tag"));
    }

    const size_t ciphertext_length = sealed_data.size() - 16;
    span<const byte> ciphertext = sealed_data.first(ciphertext_length);
    span<const byte> received_tag = sealed_data.subspan(ciphertext_length, 16);

    byte poly_key_block[64]{};
    chacha20_block(span<const byte, 32>(key.data(), 32), 0, span<const byte, 12>(nonce.data(), 12), poly_key_block);
    span<const byte, 32> poly_key(poly_key_block, 32);

    SecureVector mac_input = build_aead_mac_input(associated_data, ciphertext);
    Poly1305 poly(poly_key);
    poly.update(mac_input.as_span());
    const AeadTag expected_tag = poly.finish();

    const bool valid = constant_time_equal(expected_tag, received_tag);
    secure_zero(poly_key_block, sizeof(poly_key_block));
    if (!valid) {
        return unexpected(Error(ErrorCode::authentication_failed, "ChaCha20-Poly1305 authentication failed"));
    }

    return chacha20_xor(span<const byte, 32>(key.data(), 32),
                        1,
                        span<const byte, 12>(nonce.data(), 12),
                        ciphertext);
}

} // namespace lzrc

// The FIPS 203 reference implementation calls this symbol from its
// non-deterministic entry points. The library itself uses the deterministic
// entry points and its own random API, but the symbol must exist for linking.
extern "C" void randombytes(uint8_t* output, size_t length) {
    const auto status = lzrc::random_fill(lzrc::span<lzrc::byte>(
        reinterpret_cast<lzrc::byte*>(output), length));
    if (!status) {
        std::abort();
    }
}
