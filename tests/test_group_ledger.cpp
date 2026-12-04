#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "lzrc/group.hpp"
#include "lzrc/ledger.hpp"
#include "lzrc/mlkem1024.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

void test_group_broadcast_roundtrip_and_size() {
    vector<MlKemKeyPair> recipients;
    vector<span<const byte>> pks;
    recipients.reserve(5);
    for (int i = 0; i < 5; ++i) {
        auto kp = mlkem1024_generate();
        CHECK(kp.has_value());
        recipients.push_back(move(*kp));
    }
    for (const auto& kp : recipients) {
        pks.push_back(kp.public_key);
    }

    vector<byte> payload(65536);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<byte>((i * 131 + 17) & 0xFFU);
    }
    const string aad = "firmware-release-2026-q4";

    auto sealed = group_seal(pks, payload, as_bytes(aad));
    CHECK(sealed.has_value());

    // Payload is encrypted once: 36B header + 5 * 1648B slots + 65536B body + 16B tag
    CHECK(sealed->size() == 36U + 5U * 1648U + 65536U + 16U);

    auto listed = group_list_recipients(sealed->as_span());
    CHECK(listed.has_value());
    CHECK(listed->size() == 5U);
    for (size_t i = 0; i < 5; ++i) {
        CHECK((*listed)[i] == mlkem1024_fingerprint(recipients[i].public_key));
    }

    for (size_t i = 0; i < recipients.size(); ++i) {
        auto opened = group_open(recipients[i].public_key,
                                 recipients[i].secret_key.as_span(),
                                 sealed->as_span(),
                                 as_bytes(aad));
        CHECK(opened.has_value());
        CHECK(opened->size() == payload.size());
        CHECK(memcmp(opened->data(), payload.data(), payload.size()) == 0);
    }
}

void test_group_broadcast_attacks() {
    vector<MlKemKeyPair> recipients;
    vector<span<const byte>> pks;
    for (int i = 0; i < 3; ++i) {
        auto kp = mlkem1024_generate();
        CHECK(kp.has_value());
        recipients.push_back(move(*kp));
    }
    for (const auto& kp : recipients) {
        pks.push_back(kp.public_key);
    }

    // Reject duplicate recipient key
    vector<span<const byte>> dup_pks = {recipients[0].public_key, recipients[0].public_key};
    CHECK(!group_seal(dup_pks, as_bytes("secret")).has_value());

    // Reject empty recipient list
    vector<span<const byte>> empty_pks;
    CHECK(!group_seal(empty_pks, as_bytes("secret")).has_value());

    const string aad = "fleet-update";
    auto sealed = group_seal(pks, as_bytes("critical-config-payload"), as_bytes(aad));
    CHECK(sealed.has_value());

    // Unauthorized 4th key is rejected
    auto outsider = mlkem1024_generate();
    CHECK(outsider.has_value());
    CHECK(!group_open(outsider->public_key, outsider->secret_key.as_span(),
                      sealed->as_span(), as_bytes(aad)).has_value());

    // Wrong AAD is rejected
    CHECK(!group_open(recipients[0].public_key, recipients[0].secret_key.as_span(),
                      sealed->as_span(), as_bytes("wrong-aad")).has_value());

    // Tampering with slot 0 must fail recipient 1 too (table_hash bound in payload AAD)
    SecureVector tampered_table(sealed->size());
    memcpy(tampered_table.data(), sealed->data(), sealed->size());
    tampered_table.data()[36 + 40] ^= byte{0x01};
    CHECK(!group_open(recipients[1].public_key, recipients[1].secret_key.as_span(),
                      tampered_table.as_span(), as_bytes(aad)).has_value());

    // Tampering with payload body fails
    SecureVector tampered_body(sealed->size());
    memcpy(tampered_body.data(), sealed->data(), sealed->size());
    tampered_body.data()[tampered_body.size() - 1] ^= byte{0x80};
    CHECK(!group_open(recipients[2].public_key, recipients[2].secret_key.as_span(),
                      tampered_body.as_span(), as_bytes(aad)).has_value());
}

void test_ledger_append_verify_and_attacks() {
    auto auditor = mlkem1024_generate();
    CHECK(auditor.has_value());
    auto wrong_auditor = mlkem1024_generate();
    CHECK(wrong_auditor.has_value());

    AuditLedger ledger("validator-node-01");
    struct SampleEvent {
        uint64_t ts;
        string type;
        string body;
    };
    const vector<SampleEvent> events = {
        {1760000001ULL, "node.boot", "firmware=4.2.0"},
        {1760000010ULL, "peer.auth", "peer=8f3c... ok"},
        {1760000025ULL, "key.rekey", "epoch=12"},
        {1760000040ULL, "tx.sign", "block=994120"},
        {1760000099ULL, "audit.checkpoint", "status=clean"},
    };

    for (const auto& ev : events) {
        auto h = ledger.append(auditor->public_key, ev.ts, ev.type, as_bytes(ev.body));
        CHECK(h.has_value());
    }
    CHECK(ledger.size() == events.size());
    const Digest256 root = ledger.root_hash();

    // Valid full chain verification with anchored root
    auto opened = AuditLedger::verify_and_open(
        auditor->secret_key.as_span(), ledger.sealed_entries(), "validator-node-01", &root);
    CHECK(opened.has_value());
    CHECK(opened->size() == events.size());
    for (size_t i = 0; i < events.size(); ++i) {
        CHECK((*opened)[i].index == static_cast<uint64_t>(i));
        CHECK((*opened)[i].timestamp == events[i].ts);
        CHECK((*opened)[i].event_type == events[i].type);
        CHECK((*opened)[i].payload.size() == events[i].body.size());
        CHECK(memcmp((*opened)[i].payload.data(), events[i].body.data(), events[i].body.size()) == 0);
    }
    CHECK(opened->back().chain_hash == root);

    auto clone_entries = [&]() {
        vector<SecureVector> copy;
        copy.reserve(ledger.sealed_entries().size());
        for (const auto& e : ledger.sealed_entries()) {
            SecureVector v(e.size());
            memcpy(v.data(), e.data(), e.size());
            copy.push_back(move(v));
        }
        return copy;
    };

    // Attack 1: deletion of middle entry #2
    {
        auto entries = clone_entries();
        entries.erase(entries.begin() + 2);
        CHECK(!AuditLedger::verify_and_open(
            auditor->secret_key.as_span(), entries, "validator-node-01", nullptr).has_value());
    }

    // Attack 2: reordering (swap entries #1 and #2)
    {
        auto entries = clone_entries();
        swap(entries[1], entries[2]);
        CHECK(!AuditLedger::verify_and_open(
            auditor->secret_key.as_span(), entries, "validator-node-01", nullptr).has_value());
    }

    // Attack 3: tail truncation caught by anchored expected_root
    {
        auto entries = clone_entries();
        entries.pop_back();
        CHECK(!AuditLedger::verify_and_open(
            auditor->secret_key.as_span(), entries, "validator-node-01", &root).has_value());
    }

    // Attack 4: 1-bit tamper in entry #3
    {
        auto entries = clone_entries();
        entries[3].data()[entries[3].size() - 5] ^= byte{0x04};
        CHECK(!AuditLedger::verify_and_open(
            auditor->secret_key.as_span(), entries, "validator-node-01", &root).has_value());
    }

    // Attack 5: wrong ledger_id
    CHECK(!AuditLedger::verify_and_open(
        auditor->secret_key.as_span(), ledger.sealed_entries(), "validator-node-02", &root).has_value());

    // Attack 6: wrong auditor secret key
    CHECK(!AuditLedger::verify_and_open(
        wrong_auditor->secret_key.as_span(), ledger.sealed_entries(), "validator-node-01", &root).has_value());
}

} // namespace

int main() {
    test_group_broadcast_roundtrip_and_size();
    test_group_broadcast_attacks();
    test_ledger_append_verify_and_attacks();
    return 0;
}
