#include "lzrc/mlkem1024.hpp"

#include <cstring>

extern "C" {
#include "api.h"
#include "fips202.h"
}

namespace lzrc {

using namespace std;

namespace {

constexpr uint16_t kyber_q = 3329;

bool validate_polyvec(span<const byte> encoded) {
    // Each polynomial occupies 384 bytes and encodes 256 coefficients in
    // 12-bit little-endian pairs. FIPS 203 requires every coefficient of the
    // encapsulation key to be strictly smaller than q.
    for (size_t coefficient = 0; coefficient < 256; coefficient += 2) {
        const size_t offset = (coefficient / 2) * 3;
        const uint16_t first = static_cast<uint16_t>(
            static_cast<uint16_t>(to_integer<unsigned int>(encoded[offset])) |
            (static_cast<uint16_t>(to_integer<unsigned int>(encoded[offset + 1]) & 0x0fU) << 8));
        const uint16_t second = static_cast<uint16_t>(
            (static_cast<uint16_t>(to_integer<unsigned int>(encoded[offset + 1])) >> 4) |
            (static_cast<uint16_t>(to_integer<unsigned int>(encoded[offset + 2])) << 4));
        if (first >= kyber_q || second >= kyber_q) {
            return false;
        }
    }
    return true;
}

} // namespace

Result<MlKemKeyPair> mlkem1024_generate() {
    auto seed = random_bytes(mlkem1024_seed_bytes);
    if (!seed) {
        return unexpected(seed.error());
    }
    return mlkem1024_from_seed(seed->as_span());
}

Result<MlKemKeyPair> mlkem1024_from_seed(span<const byte> seed) {
    if (seed.size() != mlkem1024_seed_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "ML-KEM-1024 key generation requires 64 seed bytes"));
    }
    MlKemKeyPair key_pair;
    if (pqcrystals_kyber1024_ref_keypair_derand(reinterpret_cast<uint8_t*>(key_pair.public_key.data()), reinterpret_cast<uint8_t*>(key_pair.secret_key.data()), reinterpret_cast<const uint8_t*>(seed.data())) != 0) {
        return unexpected(Error(ErrorCode::internal_error, "ML-KEM-1024 key generation failed"));
    }
    return key_pair;
}

Result<MlKemEncapsulation> mlkem1024_encapsulate(span<const byte> public_key) {
    auto coins = random_bytes(32);
    if (!coins) {
        return unexpected(coins.error());
    }
    return mlkem1024_encapsulate_deterministic(public_key, coins->as_span());
}

Result<MlKemEncapsulation> mlkem1024_encapsulate_deterministic(span<const byte> public_key,
                                                               span<const byte> coins) {
    if (public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "ML-KEM-1024 public key must be 1568 bytes"));
    }
    if (coins.size() != 32) {
        return unexpected(Error(ErrorCode::invalid_argument, "ML-KEM-1024 encapsulation requires 32 random bytes"));
    }
    if (!mlkem1024_validate_public_key(public_key)) {
        return unexpected(Error(ErrorCode::invalid_key, "ML-KEM-1024 public key is not canonically encoded"));
    }

    MlKemEncapsulation result;
    if (pqcrystals_kyber1024_ref_enc_derand(reinterpret_cast<uint8_t*>(result.ciphertext.data()), reinterpret_cast<uint8_t*>(result.shared_secret.data()), reinterpret_cast<const uint8_t*>(public_key.data()), reinterpret_cast<const uint8_t*>(coins.data())) != 0) {
        return unexpected(Error(ErrorCode::internal_error, "ML-KEM-1024 encapsulation failed"));
    }
    return result;
}

Result<MlKemSharedSecret> mlkem1024_decapsulate(span<const byte> ciphertext,
                                                span<const byte> secret_key) {
    if (ciphertext.size() != mlkem1024_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::invalid_ciphertext, "ML-KEM-1024 ciphertext must be 1568 bytes"));
    }
    if (secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "ML-KEM-1024 secret key must be 3168 bytes"));
    }
    if (!mlkem1024_validate_secret_key(secret_key)) {
        return unexpected(Error(ErrorCode::invalid_key, "ML-KEM-1024 secret key fails its integrity check"));
    }

    MlKemSharedSecret result;
    if (pqcrystals_kyber1024_ref_dec(reinterpret_cast<uint8_t*>(result.data()), reinterpret_cast<const uint8_t*>(ciphertext.data()), reinterpret_cast<const uint8_t*>(secret_key.data())) != 0) {
        return unexpected(Error(ErrorCode::internal_error, "ML-KEM-1024 decapsulation failed"));
    }
    return result;
}

bool mlkem1024_validate_public_key(span<const byte> public_key) {
    if (public_key.size() != mlkem1024_public_key_bytes) {
        return false;
    }
    for (size_t index = 0; index < 4; ++index) {
        if (!validate_polyvec(public_key.subspan(index * 384, 384))) {
            return false;
        }
    }
    return true;
}

bool mlkem1024_validate_secret_key(span<const byte> secret_key) {
    if (secret_key.size() != mlkem1024_secret_key_bytes) {
        return false;
    }
    constexpr size_t indcpa_secret_key_bytes = 1536;
    constexpr size_t hash_offset = indcpa_secret_key_bytes + mlkem1024_public_key_bytes;
    const span<const byte> public_key = secret_key.subspan(indcpa_secret_key_bytes, mlkem1024_public_key_bytes);
    if (!mlkem1024_validate_public_key(public_key)) {
        return false;
    }
    // FIPS 203 stores H(ek), where H is SHA3-256, in the secret key.
    array<byte, 32> expected{};
    sha3_256(reinterpret_cast<uint8_t*>(expected.data()),
             reinterpret_cast<const uint8_t*>(public_key.data()),
             public_key.size());
    return constant_time_equal(expected, secret_key.subspan(hash_offset, expected.size()));
}

Digest256 mlkem1024_fingerprint(span<const byte> public_key) {
    return sha256(public_key);
}

} // namespace lzrc
