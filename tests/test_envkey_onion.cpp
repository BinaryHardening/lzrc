#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "lzrc/envkey.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/onion.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

bool contains_bytes(span<const byte> haystack, string_view needle) {
    const auto n = as_bytes(needle);
    return search(haystack.begin(), haystack.end(), n.begin(), n.end()) != haystack.end();
}

void test_envkey_scope_and_attacks() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    EnvScope scope;
    scope.engagement_id = "ENG-2026-042";
    scope.not_before = 1000ULL;
    scope.expires_at = 2000ULL;
    scope.claims = {
        {"domain", "lab.corp.internal"},
        {"host", "app-01"},
        {"os", "windows"},
    };

    const string secret = "authorized-assessment-config-payload";
    auto blob = env_seal(kp->public_key, as_bytes(secret), scope, as_bytes("roe-v1"));
    CHECK(blob.has_value());

    // Claim values must NOT leak into the sealed blob
    CHECK(!contains_bytes(blob->as_span(), "lab.corp.internal"));
    CHECK(!contains_bytes(blob->as_span(), "app-01"));
    CHECK(!contains_bytes(blob->as_span(), secret));

    // Inspect public metadata
    auto meta = env_inspect(blob->as_span());
    CHECK(meta.has_value());
    CHECK(meta->engagement_id == "ENG-2026-042");
    CHECK(meta->not_before == 1000ULL);
    CHECK(meta->expires_at == 2000ULL);

    // Valid open with claims in different order
    EnvScope reordered = scope;
    reordered.claims = {
        {"os", "windows"},
        {"domain", "lab.corp.internal"},
        {"host", "app-01"},
    };
    auto opened = env_open(kp->secret_key.as_span(), blob->as_span(), reordered, 1500ULL, as_bytes("roe-v1"));
    CHECK(opened.has_value());
    CHECK(opened->to_string() == secret);

    // Outside time window: too early / expired
    CHECK(!env_open(kp->secret_key.as_span(), blob->as_span(), scope, 999ULL, as_bytes("roe-v1")).has_value());
    CHECK(!env_open(kp->secret_key.as_span(), blob->as_span(), scope, 2001ULL, as_bytes("roe-v1")).has_value());

    // Wrong host claim (out-of-scope machine)
    EnvScope wrong_host = scope;
    wrong_host.claims[1].second = "app-02";
    CHECK(!env_open(kp->secret_key.as_span(), blob->as_span(), wrong_host, 1500ULL, as_bytes("roe-v1")).has_value());

    // Missing claim
    EnvScope missing_claim = scope;
    missing_claim.claims.pop_back();
    CHECK(!env_open(kp->secret_key.as_span(), blob->as_span(), missing_claim, 1500ULL, as_bytes("roe-v1")).has_value());

    // Wrong engagement_id
    EnvScope wrong_eng = scope;
    wrong_eng.engagement_id = "ENG-2026-999";
    CHECK(!env_open(kp->secret_key.as_span(), blob->as_span(), wrong_eng, 1500ULL, as_bytes("roe-v1")).has_value());

    // Tampering with expires_at in header to extend window must fail AEAD auth
    SecureVector extended(blob->as_span());
    extended.data()[20] ^= byte{0xFF};
    CHECK(!env_open(kp->secret_key.as_span(), extended.as_span(), scope, 1500ULL, as_bytes("roe-v1")).has_value());
}

void test_pq_onion_3_hop_and_attacks() {
    auto hop0 = mlkem1024_generate();
    auto hop1 = mlkem1024_generate();
    auto hop2 = mlkem1024_generate();
    CHECK(hop0.has_value() && hop1.has_value() && hop2.has_value());

    vector<OnionHop> route = {
        {"relay-edge-01", hop0->public_key},
        {"relay-pivot-02", hop1->public_key},
        {"exit-collector-03", hop2->public_key},
    };

    const string secret_msg = "telemetries-and-findings-end-to-end-encrypted";
    const string aad = "op-channel-7";
    auto packet = onion_wrap(route, as_bytes(secret_msg), as_bytes(aad));
    CHECK(packet.has_value());

    // Neither plaintext nor downstream hop names appear in outer packet
    CHECK(!contains_bytes(packet->as_span(), secret_msg));
    CHECK(!contains_bytes(packet->as_span(), "relay-pivot-02"));
    CHECK(!contains_bytes(packet->as_span(), "exit-collector-03"));

    // Wrong hop cannot peel outer layer
    CHECK(!onion_peel(hop1->secret_key.as_span(), packet->as_span()).has_value());

    // Hop 0 peels outer layer -> learns only next_hop = "relay-pivot-02"
    auto layer0 = onion_peel(hop0->secret_key.as_span(), packet->as_span());
    CHECK(layer0.has_value());
    CHECK(!layer0->is_final);
    CHECK(layer0->hop_index == 0U);
    CHECK(layer0->next_hop == "relay-pivot-02");
    CHECK(!contains_bytes(layer0->payload.as_span(), secret_msg));
    CHECK(!contains_bytes(layer0->payload.as_span(), "exit-collector-03"));

    // Hop 1 peels middle layer -> learns only next_hop = "exit-collector-03"
    auto layer1 = onion_peel(hop1->secret_key.as_span(), layer0->payload.as_span());
    CHECK(layer1.has_value());
    CHECK(!layer1->is_final);
    CHECK(layer1->hop_index == 1U);
    CHECK(layer1->next_hop == "exit-collector-03");
    CHECK(!contains_bytes(layer1->payload.as_span(), secret_msg));

    // Hop 2 (final) with wrong AAD fails
    CHECK(!onion_peel(hop2->secret_key.as_span(), layer1->payload.as_span(), as_bytes("wrong-aad")).has_value());

    // Hop 2 (final) with right AAD recovers exact plaintext
    auto layer2 = onion_peel(hop2->secret_key.as_span(), layer1->payload.as_span(), as_bytes(aad));
    CHECK(layer2.has_value());
    CHECK(layer2->is_final);
    CHECK(layer2->hop_index == 2U);
    CHECK(layer2->next_hop.empty());
    CHECK(layer2->payload.to_string() == secret_msg);

    // Tampering with hop_index header byte fails AEAD authentication
    SecureVector tampered(layer1->payload.as_span());
    tampered.data()[12] ^= byte{0x01};
    CHECK(!onion_peel(hop2->secret_key.as_span(), tampered.as_span(), as_bytes(aad)).has_value());
}

} // namespace

int main() {
    test_envkey_scope_and_attacks();
    test_pq_onion_3_hop_and_attacks();
    return 0;
}
