#include "lzrc/threshold.hpp"

#include <cstring>
#include <set>

#include "format.hpp"
#include "lzrc/envelope.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view share_magic = "LZRCSHR1";
constexpr uint8_t share_version = 1;

// Constant-time GF(256) multiplication modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
uint8_t gf_mul(uint8_t a, uint8_t b) noexcept {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        const uint8_t mask = static_cast<uint8_t>(-(b & 1U));
        p ^= static_cast<uint8_t>(a & mask);
        const uint8_t hi = static_cast<uint8_t>(-((a >> 7) & 1U));
        a = static_cast<uint8_t>((a << 1) ^ (0x1BU & hi));
        b >>= 1;
    }
    return p;
}

// Constant-time GF(256) multiplicative inverse via a^254 (Fermat's little theorem).
uint8_t gf_inv(uint8_t a) noexcept {
    uint8_t res = 1;
    uint8_t base = a;
    uint8_t exp = 254;
    for (int i = 0; i < 8; ++i) {
        const uint8_t bit = static_cast<uint8_t>(exp & 1U);
        const uint8_t prod = gf_mul(res, base);
        const uint8_t mask = static_cast<uint8_t>(-bit);
        res = static_cast<uint8_t>((prod & mask) | (res & static_cast<uint8_t>(~mask)));
        base = gf_mul(base, base);
        exp >>= 1;
    }
    return res;
}

string build_share_aad(string_view label) {
    string aad = "lzrc.threshold.v1|";
    aad += label;
    return aad;
}

} // namespace

Result<vector<ThresholdShare>> split_secret(span<const byte> secret,
                                            uint8_t threshold,
                                            uint8_t total_shares) {
    if (secret.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "secret must not be empty"));
    }
    if (threshold < 2 || total_shares < threshold) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "threshold must be >= 2 and <= total_shares (<= 255)"));
    }

    const Digest256 commitment = sha256(secret);
    const size_t secret_len = secret.size();
    const size_t coeff_count = static_cast<size_t>(threshold - 1);

    auto rand_coeffs = random_bytes(secret_len * coeff_count);
    if (!rand_coeffs) {
        return unexpected(rand_coeffs.error());
    }

    vector<ThresholdShare> shares(total_shares);
    for (uint8_t s = 0; s < total_shares; ++s) {
        shares[s].index = static_cast<uint8_t>(s + 1);
        shares[s].threshold = threshold;
        shares[s].total = total_shares;
        shares[s].commitment = commitment;
        shares[s].data.resize(secret_len);
    }

    for (size_t pos = 0; pos < secret_len; ++pos) {
        const uint8_t a0 = static_cast<uint8_t>(secret[pos]);
        const byte* coeffs = rand_coeffs->data() + pos * coeff_count;
        for (uint8_t s = 0; s < total_shares; ++s) {
            const uint8_t x = static_cast<uint8_t>(s + 1);
            // Horner evaluation: f(x) = a0 + a1*x + ... + a_{k-1}*x^{k-1}
            uint8_t y = 0;
            for (size_t c = coeff_count; c > 0; --c) {
                y = static_cast<uint8_t>(gf_mul(y, x) ^ static_cast<uint8_t>(coeffs[c - 1]));
            }
            y = static_cast<uint8_t>(gf_mul(y, x) ^ a0);
            shares[s].data.data()[pos] = static_cast<byte>(y);
        }
    }

    return shares;
}

Result<SecureVector> recover_secret(span<const ThresholdShare> shares) {
    if (shares.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "no shares provided"));
    }
    const uint8_t k = shares[0].threshold;
    const uint8_t n = shares[0].total;
    const size_t len = shares[0].data.size();
    const Digest256 expected_commit = shares[0].commitment;

    if (k < 2 || n < k || len == 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid share parameters"));
    }
    if (shares.size() < k) {
        return unexpected(Error(ErrorCode::invalid_argument, "not enough shares to meet threshold"));
    }

    set<uint8_t> seen_indices;
    vector<const ThresholdShare*> selected;
    selected.reserve(k);

    for (const auto& share : shares) {
        if (share.index == 0 || share.index > n ||
            share.threshold != k || share.total != n ||
            share.data.size() != len ||
            !constant_time_equal(span<const byte>(share.commitment), span<const byte>(expected_commit))) {
            return unexpected(Error(ErrorCode::authentication_failed, "inconsistent threshold share"));
        }
        if (seen_indices.insert(share.index).second) {
            selected.push_back(&share);
            if (selected.size() == k) {
                break;
            }
        }
    }
    if (selected.size() < k) {
        return unexpected(Error(ErrorCode::invalid_argument, "not enough distinct shares to meet threshold"));
    }

    // Precompute Lagrange basis coefficients L_i(0) = prod_{j != i} x_j / (x_j ^ x_i)
    vector<uint8_t> lagrange(k, 1);
    for (size_t i = 0; i < k; ++i) {
        const uint8_t xi = selected[i]->index;
        uint8_t num = 1;
        uint8_t den = 1;
        for (size_t j = 0; j < k; ++j) {
            if (i == j) continue;
            const uint8_t xj = selected[j]->index;
            num = gf_mul(num, xj);
            den = gf_mul(den, static_cast<uint8_t>(xj ^ xi));
        }
        lagrange[i] = gf_mul(num, gf_inv(den));
    }

    SecureVector recovered(len);
    for (size_t pos = 0; pos < len; ++pos) {
        uint8_t acc = 0;
        for (size_t i = 0; i < k; ++i) {
            acc ^= gf_mul(static_cast<uint8_t>(selected[i]->data.data()[pos]), lagrange[i]);
        }
        recovered.data()[pos] = static_cast<byte>(acc);
    }

    const Digest256 actual_commit = sha256(recovered.as_span());
    if (!constant_time_equal(span<const byte>(actual_commit), span<const byte>(expected_commit))) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "recovered secret failed commitment verification"));
    }
    return recovered;
}

SecureVector encode_share(const ThresholdShare& share) {
    // 8B magic + 1B ver + 1B idx + 1B k + 1B n + 4B len + 32B commit + data
    SecureVector out(16 + 32 + share.data.size());
    detail::put_magic(out.data(), share_magic);
    out.data()[8] = byte{share_version};
    out.data()[9] = byte{share.index};
    out.data()[10] = byte{share.threshold};
    out.data()[11] = byte{share.total};
    detail::put_u32(out.data() + 12, static_cast<uint32_t>(share.data.size()));
    memcpy(out.data() + 16, share.commitment.data(), 32);
    if (share.data.size() != 0) {
        memcpy(out.data() + 48, share.data.data(), share.data.size());
    }
    return out;
}

Result<ThresholdShare> decode_share(span<const byte> encoded) {
    if (encoded.size() < 49 || !detail::has_magic(encoded, share_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid share header"));
    }
    if (encoded[8] != byte{share_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported share version"));
    }
    const uint32_t data_len = detail::get_u32(encoded.data() + 12);
    if (data_len == 0 || data_len != encoded.size() - 48) {
        return unexpected(Error(ErrorCode::malformed_envelope, "share length mismatch"));
    }
    ThresholdShare share;
    share.index = static_cast<uint8_t>(encoded[9]);
    share.threshold = static_cast<uint8_t>(encoded[10]);
    share.total = static_cast<uint8_t>(encoded[11]);
    memcpy(share.commitment.data(), encoded.data() + 16, 32);
    share.data.assign(encoded.subspan(48, data_len));
    return share;
}

Result<vector<SecureVector>> seal_threshold_shares(
    span<const byte> secret,
    uint8_t threshold,
    span<const span<const byte>> guardian_public_keys,
    string_view label) {
    if (guardian_public_keys.size() > 255) {
        return unexpected(Error(ErrorCode::invalid_argument, "at most 255 guardians supported"));
    }
    auto shares = split_secret(secret, threshold, static_cast<uint8_t>(guardian_public_keys.size()));
    if (!shares) return unexpected(shares.error());

    const string aad = build_share_aad(label);
    const span<const byte> aad_span(reinterpret_cast<const byte*>(aad.data()), aad.size());

    vector<SecureVector> sealed;
    sealed.reserve(shares->size());
    for (size_t i = 0; i < shares->size(); ++i) {
        SecureVector encoded = encode_share((*shares)[i]);
        auto env = seal_envelope(guardian_public_keys[i], encoded.as_span(), aad_span);
        if (!env) return unexpected(env.error());
        sealed.push_back(move(*env));
    }
    return sealed;
}

Result<ThresholdShare> open_threshold_share(
    span<const byte> guardian_secret_key,
    span<const byte> sealed_share,
    string_view label) {
    const string aad = build_share_aad(label);
    const span<const byte> aad_span(reinterpret_cast<const byte*>(aad.data()), aad.size());
    auto opened = open_envelope(guardian_secret_key, sealed_share, aad_span);
    if (!opened) return unexpected(opened.error());
    return decode_share(opened->as_span());
}

} // namespace lzrc
