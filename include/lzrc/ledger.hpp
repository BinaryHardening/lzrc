#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

// One decrypted entry from a post-quantum hash-chained audit ledger.
struct LedgerEntry {
    uint64_t index{0};
    uint64_t timestamp{0};
    string event_type{};
    SecureVector payload{};
    Digest256 chain_hash{};
};

// Append-only, post-quantum encrypted, hash-chained audit ledger.
// Every entry is sealed with ML-KEM-1024 + ChaCha20-Poly1305 with its sequence
// index, timestamp, and previous chain hash bound into the AEAD AAD. Deleting,
// reordering, truncating, or modifying any entry breaks verification.
class AuditLedger {
public:
    explicit AuditLedger(string_view ledger_id = "default");

    // Appends a new encrypted event and advances the cryptographic chain hash.
    [[nodiscard]] Result<Digest256> append(span<const byte> auditor_public_key,
                                           uint64_t timestamp,
                                           string_view event_type,
                                           span<const byte> payload);

    [[nodiscard]] const Digest256& root_hash() const noexcept { return chain_hash_; }
    [[nodiscard]] size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] const vector<SecureVector>& sealed_entries() const noexcept { return entries_; }

    // Verifies the entire hash chain and decrypts every entry.
    // If expected_root is non-null, also enforces that the final chain hash
    // matches the externally anchored checkpoint (detecting tail truncation).
    [[nodiscard]] static Result<vector<LedgerEntry>> verify_and_open(
        span<const byte> auditor_secret_key,
        span<const SecureVector> sealed_entries,
        string_view ledger_id = "default",
        const Digest256* expected_root = nullptr);

private:
    string ledger_id_{};
    Digest256 chain_hash_{};
    vector<SecureVector> entries_{};
};

} // namespace lzrc
