#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

inline constexpr size_t onion_max_hops = 8;

struct OnionHop {
    string hop_id{};
    span<const byte> public_key{};
};

struct OnionLayer {
    bool is_final{false};
    uint8_t hop_index{0};
    string next_hop{};
    SecureVector payload{};
};

// Wraps plaintext in N nested ML-KEM-1024 + ChaCha20-Poly1305 layers
// (1 <= route.size() <= 8). Route order is [entry_hop, ..., final_destination].
// Intermediate relays learn only next_hop and the opaque inner packet; only the
// final destination recovers plaintext (with associated_data bound).
[[nodiscard]] Result<SecureVector> onion_wrap(span<const OnionHop> route,
                                              span<const byte> plaintext,
                                              span<const byte> associated_data = {});

// Peels one layer using the current hop's ML-KEM-1024 secret key.
// Pass associated_data when peeling the final destination layer.
[[nodiscard]] Result<OnionLayer> onion_peel(span<const byte> hop_secret_key,
                                            span<const byte> onion_packet,
                                            span<const byte> associated_data = {});

} // namespace lzrc
