#pragma once

#include <array>
#include <cstddef>
#include <span>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t mlkem1024_public_key_bytes = 1568;
inline constexpr size_t mlkem1024_secret_key_bytes = 3168;
inline constexpr size_t mlkem1024_ciphertext_bytes = 1568;
inline constexpr size_t mlkem1024_shared_secret_bytes = 32;
inline constexpr size_t mlkem1024_seed_bytes = 64;

using MlKemPublicKey = array<byte, mlkem1024_public_key_bytes>;
using MlKemCiphertext = array<byte, mlkem1024_ciphertext_bytes>;
using MlKemSharedSecret = SecureArray<mlkem1024_shared_secret_bytes>;
using MlKemSecretKey = SecureArray<mlkem1024_secret_key_bytes>;

struct MlKemKeyPair {
    MlKemPublicKey public_key{};
    MlKemSecretKey secret_key{};
};

struct MlKemEncapsulation {
    MlKemCiphertext ciphertext{};
    MlKemSharedSecret shared_secret{};
};

[[nodiscard]] Result<MlKemKeyPair> mlkem1024_generate();
[[nodiscard]] Result<MlKemKeyPair> mlkem1024_from_seed(span<const byte> seed);
[[nodiscard]] Result<MlKemEncapsulation> mlkem1024_encapsulate(span<const byte> public_key);
[[nodiscard]] Result<MlKemEncapsulation> mlkem1024_encapsulate_deterministic(span<const byte> public_key,
                                                                             span<const byte> coins);
[[nodiscard]] Result<MlKemSharedSecret> mlkem1024_decapsulate(span<const byte> ciphertext,
                                                              span<const byte> secret_key);

[[nodiscard]] bool mlkem1024_validate_public_key(span<const byte> public_key);
[[nodiscard]] bool mlkem1024_validate_secret_key(span<const byte> secret_key);
[[nodiscard]] Digest256 mlkem1024_fingerprint(span<const byte> public_key);

} // namespace lzrc
