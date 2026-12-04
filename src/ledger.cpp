#include "lzrc/ledger.hpp"

#include <cstring>

#include "format.hpp"
#include "lzrc/base64.hpp"
#include "lzrc/envelope.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view ledger_magic = "LZRCLDG1";
constexpr uint32_t ledger_version = 1;
constexpr size_t max_event_type_bytes = 1024;

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

Digest256 genesis_hash(string_view ledger_id) {
    string seed = "lzrc.ledger.genesis.v1|";
    seed += ledger_id;
    return sha256(as_bytes(seed));
}

Digest256 advance_chain(const Digest256& prev, span<const byte> sealed_entry) {
    SecureVector buf(32 + sealed_entry.size());
    memcpy(buf.data(), prev.data(), 32);
    memcpy(buf.data() + 32, sealed_entry.data(), sealed_entry.size());
    return sha256(buf.as_span());
}

string make_entry_aad(string_view ledger_id, uint64_t index, const Digest256& prev_hash) {
    string aad = "lzrc.ledger.v1|";
    aad += ledger_id;
    aad.push_back('|');
    aad += to_string(index);
    aad.push_back('|');
    aad += hex_encode(prev_hash);
    return aad;
}

} // namespace

AuditLedger::AuditLedger(string_view ledger_id)
    : ledger_id_(ledger_id), chain_hash_(genesis_hash(ledger_id)) {}

Result<Digest256> AuditLedger::append(span<const byte> auditor_public_key,
                                      uint64_t timestamp,
                                      string_view event_type,
                                      span<const byte> payload) {
    if (event_type.empty() || event_type.size() > max_event_type_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid ledger event_type"));
    }

    const uint64_t index = static_cast<uint64_t>(entries_.size());
    // Plaintext layout: magic(8) | ver(4) | index(8) | ts(8) | prev_hash(32) | type_len(4) | type | payload
    SecureVector plain(8 + 4 + 8 + 8 + 32 + 4 + event_type.size() + payload.size());
    size_t pos = 0;
    detail::put_magic(plain.data() + pos, ledger_magic);
    pos += 8;
    detail::put_u32(plain.data() + pos, ledger_version);
    pos += 4;
    detail::put_u64(plain.data() + pos, index);
    pos += 8;
    detail::put_u64(plain.data() + pos, timestamp);
    pos += 8;
    memcpy(plain.data() + pos, chain_hash_.data(), 32);
    pos += 32;
    detail::put_u32(plain.data() + pos, static_cast<uint32_t>(event_type.size()));
    pos += 4;
    memcpy(plain.data() + pos, event_type.data(), event_type.size());
    pos += event_type.size();
    if (!payload.empty()) {
        memcpy(plain.data() + pos, payload.data(), payload.size());
    }

    const string aad = make_entry_aad(ledger_id_, index, chain_hash_);
    auto sealed = seal_envelope(auditor_public_key, plain.as_span(), as_bytes(aad));
    if (!sealed) return unexpected(sealed.error());

    chain_hash_ = advance_chain(chain_hash_, sealed->as_span());
    entries_.push_back(move(*sealed));
    return chain_hash_;
}

Result<vector<LedgerEntry>> AuditLedger::verify_and_open(
    span<const byte> auditor_secret_key,
    span<const SecureVector> sealed_entries,
    string_view ledger_id,
    const Digest256* expected_root) {
    Digest256 current_hash = genesis_hash(ledger_id);
    vector<LedgerEntry> result;
    result.reserve(sealed_entries.size());

    for (size_t i = 0; i < sealed_entries.size(); ++i) {
        const uint64_t expected_idx = static_cast<uint64_t>(i);
        const string aad = make_entry_aad(ledger_id, expected_idx, current_hash);
        auto opened = open_envelope(auditor_secret_key, sealed_entries[i].as_span(), as_bytes(aad));
        if (!opened) {
            return unexpected(Error(ErrorCode::authentication_failed,
                                    "ledger entry " + to_string(i) + " failed authentication or chain link"));
        }

        const span<const byte> data = opened->as_span();
        constexpr size_t min_bytes = 8 + 4 + 8 + 8 + 32 + 4;
        if (data.size() < min_bytes || !detail::has_magic(data, ledger_magic)) {
            return unexpected(Error(ErrorCode::malformed_envelope, "invalid ledger entry header"));
        }
        size_t pos = 8;
        if (detail::get_u32(data.data() + pos) != ledger_version) {
            return unexpected(Error(ErrorCode::unsupported_version, "unsupported ledger entry version"));
        }
        pos += 4;
        const uint64_t stored_idx = detail::get_u64(data.data() + pos);
        pos += 8;
        const uint64_t ts = detail::get_u64(data.data() + pos);
        pos += 8;
        const span<const byte> stored_prev = data.subspan(pos, 32);
        pos += 32;
        const uint32_t type_len = detail::get_u32(data.data() + pos);
        pos += 4;

        if (stored_idx != expected_idx ||
            !constant_time_equal(stored_prev, span<const byte>(current_hash)) ||
            type_len == 0 || type_len > max_event_type_bytes || pos + type_len > data.size()) {
            return unexpected(Error(ErrorCode::authentication_failed, "ledger entry integrity mismatch"));
        }

        LedgerEntry entry;
        entry.index = stored_idx;
        entry.timestamp = ts;
        entry.event_type.assign(reinterpret_cast<const char*>(data.data() + pos), type_len);
        pos += type_len;
        entry.payload.assign(data.subspan(pos));

        current_hash = advance_chain(current_hash, sealed_entries[i].as_span());
        entry.chain_hash = current_hash;
        result.push_back(move(entry));
    }

    if (expected_root != nullptr &&
        !constant_time_equal(span<const byte>(current_hash), span<const byte>(*expected_root))) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "ledger root hash mismatch (possible truncation)"));
    }

    return result;
}

} // namespace lzrc
