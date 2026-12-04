#include "lzrc/hybrid.hpp"

#include <cstring>

#include "format.hpp"
#include "lzrc/crypto.hpp"

namespace lzrc {

using namespace std;

namespace {

// Constant-time Curve25519 field arithmetic (16 signed 64-bit limbs, radix 2^16).
using Fe = array<int64_t, 16>;

void fe_carry(Fe& o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        const int64_t c = o[i] >> 16;
        const int next = (i + 1) & 15;
        o[next] += (c - 1) * (i == 15 ? 38 : 1);
        o[i] -= c << 16;
    }
}

void fe_cswap(Fe& p, Fe& q, int64_t b) noexcept {
    const int64_t mask = -b;
    for (int i = 0; i < 16; ++i) {
        const int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void fe_unpack(Fe& o, const uint8_t* in) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(in[2 * i]) + (static_cast<int64_t>(in[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

void fe_pack(uint8_t* out, const Fe& n) noexcept {
    Fe t = n;
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    Fe m{};
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        out[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        out[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

void fe_add(Fe& o, const Fe& a, const Fe& b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void fe_sub(Fe& o, const Fe& a, const Fe& b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void fe_mul(Fe& o, const Fe& a, const Fe& b) noexcept {
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) {
        o[i] = t[i];
    }
    fe_carry(o);
    fe_carry(o);
}

void fe_sq(Fe& o, const Fe& a) noexcept { fe_mul(o, a, a); }

void fe_inv(Fe& o, const Fe& i) noexcept {
    Fe c = i;
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) {
            fe_mul(c, c, i);
        }
    }
    o = c;
}

void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) noexcept {
    uint8_t z[32];
    memcpy(z, scalar, 32);
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    Fe x{};
    fe_unpack(x, point);

    Fe a{};
    Fe b = x;
    Fe c{};
    Fe d{};
    a[0] = 1;
    d[0] = 1;

    Fe e{};
    Fe f{};
    Fe a24{};
    a24[0] = 0xdb41;
    a24[1] = 1;

    for (int i = 254; i >= 0; --i) {
        const int64_t bit = (z[i >> 3] >> (i & 7)) & 1;
        fe_cswap(a, b, bit);
        fe_cswap(c, d, bit);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, a24);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        fe_cswap(a, b, bit);
        fe_cswap(c, d, bit);
    }

    fe_inv(c, c);
    fe_mul(a, a, c);
    fe_pack(out, a);
    secure_zero(z, sizeof(z));
}

bool is_all_zero_ct(const uint8_t* data, size_t len) noexcept {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        acc |= data[i];
    }
    return acc == 0;
}

constexpr string_view hybrid_combiner_info = "LZRC-HYBRID-X25519-MLKEM1024/v1";
constexpr string_view hybrid_env_magic = "LZRCHYB1";
constexpr string_view hybrid_env_kdf_info = "LZRC-HYBRID/v1/envelope";
constexpr uint8_t hybrid_env_version = 1;
constexpr uint8_t hybrid_env_suite = 2; // 2 = X25519 + ML-KEM-1024 + ChaCha20-Poly1305
constexpr size_t hybrid_env_header_bytes = 36;

SecureArray<hybrid_shared_secret_bytes> combine_secrets(
    span<const byte> ss_mlkem,
    span<const byte> ss_x25519,
    span<const byte> ct_mlkem,
    span<const byte> ct_x25519,
    span<const byte> pk_x25519) {
    SecureVector ikm(ss_mlkem.size() + ss_x25519.size());
    memcpy(ikm.data(), ss_mlkem.data(), ss_mlkem.size());
    memcpy(ikm.data() + ss_mlkem.size(), ss_x25519.data(), ss_x25519.size());

    SecureVector ctx(ct_mlkem.size() + ct_x25519.size() + pk_x25519.size());
    size_t pos = 0;
    memcpy(ctx.data() + pos, ct_mlkem.data(), ct_mlkem.size());
    pos += ct_mlkem.size();
    memcpy(ctx.data() + pos, ct_x25519.data(), ct_x25519.size());
    pos += ct_x25519.size();
    memcpy(ctx.data() + pos, pk_x25519.data(), pk_x25519.size());

    const Digest256 salt = sha256(ctx.as_span());
    SecureVector derived = hkdf_sha256(
        ikm.as_span(),
        span<const byte>(salt.data(), salt.size()),
        span<const byte>(reinterpret_cast<const byte*>(hybrid_combiner_info.data()),
                         hybrid_combiner_info.size()),
        hybrid_shared_secret_bytes);

    SecureArray<hybrid_shared_secret_bytes> out;
    memcpy(out.data(), derived.data(), hybrid_shared_secret_bytes);
    return out;
}

} // namespace

Result<SecureArray<x25519_key_bytes>> x25519(span<const byte> scalar, span<const byte> u_coordinate) {
    if (scalar.size() != x25519_key_bytes || u_coordinate.size() != x25519_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "X25519 inputs must be 32 bytes"));
    }
    SecureArray<x25519_key_bytes> shared;
    x25519_scalarmult(reinterpret_cast<uint8_t*>(shared.data()),
                      reinterpret_cast<const uint8_t*>(scalar.data()),
                      reinterpret_cast<const uint8_t*>(u_coordinate.data()));
    if (is_all_zero_ct(reinterpret_cast<const uint8_t*>(shared.data()), x25519_key_bytes)) {
        return unexpected(Error(ErrorCode::invalid_key, "X25519 produced non-contributory all-zero shared secret"));
    }
    return shared;
}

Result<X25519PublicKey> x25519_public_from_secret(span<const byte> secret_key) {
    if (secret_key.size() != x25519_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "X25519 secret key must be 32 bytes"));
    }
    array<byte, x25519_key_bytes> basepoint{};
    basepoint[0] = byte{9};
    auto pub = x25519(secret_key, basepoint);
    if (!pub) return unexpected(pub.error());
    X25519PublicKey out{};
    memcpy(out.data(), pub->data(), x25519_key_bytes);
    return out;
}

Result<HybridKeyPair> hybrid_generate() {
    auto mlkem_kp = mlkem1024_generate();
    if (!mlkem_kp) return unexpected(mlkem_kp.error());

    auto x_sk = random_bytes(x25519_key_bytes);
    if (!x_sk) return unexpected(x_sk.error());
    auto x_pk = x25519_public_from_secret(x_sk->as_span());
    if (!x_pk) return unexpected(x_pk.error());

    HybridKeyPair out;
    memcpy(out.public_key.data(), mlkem_kp->public_key.data(), mlkem1024_public_key_bytes);
    memcpy(out.public_key.data() + mlkem1024_public_key_bytes, x_pk->data(), x25519_key_bytes);
    memcpy(out.secret_key.data(), mlkem_kp->secret_key.data(), mlkem1024_secret_key_bytes);
    memcpy(out.secret_key.data() + mlkem1024_secret_key_bytes, x_sk->data(), x25519_key_bytes);
    return out;
}

Result<HybridEncapsulation> hybrid_encapsulate(span<const byte> recipient_public_key) {
    if (recipient_public_key.size() != hybrid_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "hybrid public key must be 1600 bytes"));
    }
    const span<const byte> mlkem_pk = recipient_public_key.first(mlkem1024_public_key_bytes);
    const span<const byte> x_pk = recipient_public_key.subspan(mlkem1024_public_key_bytes, x25519_key_bytes);

    if (!mlkem1024_validate_public_key(mlkem_pk)) {
        return unexpected(Error(ErrorCode::invalid_key, "ML-KEM-1024 public key is not canonically encoded"));
    }

    auto mlkem_enc = mlkem1024_encapsulate(mlkem_pk);
    if (!mlkem_enc) return unexpected(mlkem_enc.error());

    auto eph_sk = random_bytes(x25519_key_bytes);
    if (!eph_sk) return unexpected(eph_sk.error());
    auto eph_pk = x25519_public_from_secret(eph_sk->as_span());
    if (!eph_pk) return unexpected(eph_pk.error());
    auto x_ss = x25519(eph_sk->as_span(), x_pk);
    if (!x_ss) return unexpected(x_ss.error());

    HybridEncapsulation out;
    memcpy(out.ciphertext.data(), mlkem_enc->ciphertext.data(), mlkem1024_ciphertext_bytes);
    memcpy(out.ciphertext.data() + mlkem1024_ciphertext_bytes, eph_pk->data(), x25519_key_bytes);
    out.shared_secret = combine_secrets(mlkem_enc->shared_secret.as_span(),
                                        x_ss->as_span(),
                                        span<const byte>(mlkem_enc->ciphertext),
                                        span<const byte>(*eph_pk),
                                        x_pk);
    return out;
}

Result<HybridSharedSecret> hybrid_decapsulate(span<const byte> ciphertext,
                                              span<const byte> recipient_secret_key) {
    if (ciphertext.size() != hybrid_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::invalid_ciphertext, "hybrid ciphertext must be 1600 bytes"));
    }
    if (recipient_secret_key.size() != hybrid_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "hybrid secret key must be 3200 bytes"));
    }

    const span<const byte> mlkem_ct = ciphertext.first(mlkem1024_ciphertext_bytes);
    const span<const byte> eph_x_pk = ciphertext.subspan(mlkem1024_ciphertext_bytes, x25519_key_bytes);
    const span<const byte> mlkem_sk = recipient_secret_key.first(mlkem1024_secret_key_bytes);
    const span<const byte> x_sk = recipient_secret_key.subspan(mlkem1024_secret_key_bytes, x25519_key_bytes);

    auto mlkem_ss = mlkem1024_decapsulate(mlkem_ct, mlkem_sk);
    if (!mlkem_ss) return unexpected(mlkem_ss.error());

    auto x_pk = x25519_public_from_secret(x_sk);
    if (!x_pk) return unexpected(x_pk.error());
    auto x_ss = x25519(x_sk, eph_x_pk);
    if (!x_ss) return unexpected(x_ss.error());

    return combine_secrets(mlkem_ss->as_span(),
                           x_ss->as_span(),
                           mlkem_ct,
                           eph_x_pk,
                           span<const byte>(*x_pk));
}

Result<SecureVector> hybrid_seal_envelope(span<const byte> recipient_public_key,
                                          span<const byte> plaintext,
                                          span<const byte> associated_data) {
    auto enc = hybrid_encapsulate(recipient_public_key);
    if (!enc) return unexpected(enc.error());

    auto nonce = random_bytes(12);
    if (!nonce) return unexpected(nonce.error());

    SecureVector header(hybrid_env_header_bytes);
    detail::put_magic(header.data(), hybrid_env_magic);
    header.data()[8] = byte{hybrid_env_version};
    header.data()[9] = byte{hybrid_env_suite};
    header.data()[10] = byte{0};
    header.data()[11] = byte{0};
    memcpy(header.data() + 12, nonce->data(), 12);
    detail::put_u64(header.data() + 24, static_cast<uint64_t>(plaintext.size() + 16));
    detail::put_u32(header.data() + 32, static_cast<uint32_t>(hybrid_ciphertext_bytes));

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    const Digest256 salt = sha256(span<const byte>(enc->ciphertext));
    SecureVector key = hkdf_sha256(
        enc->shared_secret.as_span(),
        span<const byte>(salt.data(), salt.size()),
        span<const byte>(reinterpret_cast<const byte*>(hybrid_env_kdf_info.data()),
                         hybrid_env_kdf_info.size()),
        32);

    auto sealed = aead_seal(key.as_span(), nonce->as_span(), aad.as_span(), plaintext);
    if (!sealed) return unexpected(sealed.error());

    SecureVector output(header.size() + enc->ciphertext.size() + sealed->size());
    size_t pos = 0;
    memcpy(output.data() + pos, header.data(), header.size());
    pos += header.size();
    memcpy(output.data() + pos, enc->ciphertext.data(), enc->ciphertext.size());
    pos += enc->ciphertext.size();
    memcpy(output.data() + pos, sealed->data(), sealed->size());
    return output;
}

Result<SecureVector> hybrid_open_envelope(span<const byte> recipient_secret_key,
                                          span<const byte> envelope,
                                          span<const byte> associated_data) {
    if (recipient_secret_key.size() != hybrid_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "hybrid secret key must be 3200 bytes"));
    }
    if (envelope.size() < hybrid_env_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "hybrid envelope is shorter than header"));
    }
    const span<const byte> header = envelope.first(hybrid_env_header_bytes);
    if (!detail::has_magic(header, hybrid_env_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "hybrid envelope magic does not match"));
    }
    if (header[8] != byte{hybrid_env_version} || header[9] != byte{hybrid_env_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported hybrid envelope version or suite"));
    }
    if (header[10] != byte{0} || header[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "hybrid envelope has unsupported flags"));
    }

    const uint64_t ct_len = detail::get_u64(header.data() + 24);
    const uint32_t kem_len = detail::get_u32(header.data() + 32);
    if (kem_len != hybrid_ciphertext_bytes || ct_len < 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid hybrid envelope lengths"));
    }
    const size_t prefix = hybrid_env_header_bytes + hybrid_ciphertext_bytes;
    if (envelope.size() < prefix || ct_len != static_cast<uint64_t>(envelope.size() - prefix)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "hybrid envelope size mismatch"));
    }

    const span<const byte> hybrid_ct = envelope.subspan(hybrid_env_header_bytes, hybrid_ciphertext_bytes);
    const span<const byte> sealed_data = envelope.subspan(prefix, static_cast<size_t>(ct_len));
    const span<const byte> nonce = header.subspan(12, 12);

    auto ss = hybrid_decapsulate(hybrid_ct, recipient_secret_key);
    if (!ss) return unexpected(ss.error());

    const Digest256 salt = sha256(hybrid_ct);
    SecureVector key = hkdf_sha256(
        ss->as_span(),
        span<const byte>(salt.data(), salt.size()),
        span<const byte>(reinterpret_cast<const byte*>(hybrid_env_kdf_info.data()),
                         hybrid_env_kdf_info.size()),
        32);

    SecureVector aad(header.size() + associated_data.size());
    memcpy(aad.data(), header.data(), header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + header.size(), associated_data.data(), associated_data.size());
    }

    return aead_open(key.as_span(), nonce, aad.as_span(), sealed_data);
}

} // namespace lzrc
