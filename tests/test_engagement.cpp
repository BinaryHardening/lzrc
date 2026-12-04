#include <string>

#include "lzrc/engagement.hpp"
#include "lzrc/mlkem1024.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

void test_engagement_guard_governance_and_kill_switch() {
    auto auditor = mlkem1024_generate();
    auto op_keys = mlkem1024_generate();
    CHECK(auditor.has_value() && op_keys.has_value());

    EngagementCharter charter;
    charter.engagement_id = "ROE-2026-ACME-01";
    charter.client_org = "Acme Corp";
    charter.not_before = 1000ULL;
    charter.expires_at = 2000ULL;
    charter.allowed_targets = {"10.10.20.5", "*.lab.corp.internal"};
    charter.excluded_targets = {"prod-billing.lab.corp.internal"};
    charter.auditor_public_key = auditor->public_key;

    // Invalid charter (no allowed targets) rejected
    EngagementCharter bad = charter;
    bad.allowed_targets.clear();
    CHECK(!EngagementGuard::create(bad).has_value());

    auto guard = EngagementGuard::create(charter);
    CHECK(guard.has_value());
    CHECK(!guard->is_halted());

    // 1. In-scope exact IP & case-insensitive wildcard subdomain -> ALLOWED
    auto r1 = guard->authorize_action("10.10.20.5", "port.scan", 1100ULL, "tcp/443");
    CHECK(r1.has_value() && r1->decision == ActionDecision::allowed);

    auto r2 = guard->authorize_action("WEB01.LAB.CORP.INTERNAL", "http.enum", 1150ULL);
    CHECK(r2.has_value() && r2->decision == ActionDecision::allowed);

    // 2. Excluded target overrides wildcard allowlist -> DENIED_EXCLUDED_TARGET
    auto r3 = guard->authorize_action("prod-billing.lab.corp.internal", "port.scan", 1200ULL);
    CHECK(r3.has_value() && r3->decision == ActionDecision::denied_excluded_target);

    // 3. Lookalike suffix and bare domain must NOT match "*.lab.corp.internal"
    auto r4 = guard->authorize_action("evillab.corp.internal", "port.scan", 1250ULL);
    CHECK(r4.has_value() && r4->decision == ActionDecision::denied_out_of_scope);

    auto r5 = guard->authorize_action("lab.corp.internal", "port.scan", 1260ULL);
    CHECK(r5.has_value() && r5->decision == ActionDecision::denied_out_of_scope);

    // 4. Time window enforcement
    auto r6 = guard->authorize_action("10.10.20.5", "port.scan", 999ULL);
    CHECK(r6.has_value() && r6->decision == ActionDecision::denied_not_started);

    auto r7 = guard->authorize_action("10.10.20.5", "port.scan", 2001ULL);
    CHECK(r7.has_value() && r7->decision == ActionDecision::denied_expired);

    // 5. Wrong-engagement kill-switch token is rejected and does NOT halt
    auto wrong_kill = EngagementGuard::issue_kill_switch(
        op_keys->public_key, "ROE-2026-OTHER-99", 1300ULL, "wrong engagement");
    CHECK(wrong_kill.has_value());
    CHECK(!guard->apply_kill_switch(op_keys->secret_key.as_span(), wrong_kill->as_span(), 1301ULL).has_value());
    CHECK(!guard->is_halted());

    // 6. Valid kill-switch halts operations immediately
    auto kill_token = EngagementGuard::issue_kill_switch(
        op_keys->public_key, charter.engagement_id, 1400ULL, "CISO requested immediate pause");
    CHECK(kill_token.has_value());
    auto halt_root = guard->apply_kill_switch(op_keys->secret_key.as_span(), kill_token->as_span(), 1405ULL);
    CHECK(halt_root.has_value());
    CHECK(guard->is_halted());
    CHECK(guard->halt_reason() == "CISO requested immediate pause");

    // 7. Even in-scope targets are now denied
    auto r8 = guard->authorize_action("10.10.20.5", "port.scan", 1500ULL);
    CHECK(r8.has_value() && r8->decision == ActionDecision::denied_halted);

    // 8. Client / blue-team auditor verifies complete tamper-evident audit trail (9 entries)
    const Digest256 final_root = guard->ledger_root();
    auto trail = AuditLedger::verify_and_open(auditor->secret_key.as_span(),
                                              guard->ledger().sealed_entries(),
                                              charter.engagement_id,
                                              &final_root);
    CHECK(trail.has_value());
    CHECK(trail->size() == 9U);
    CHECK((*trail)[0].event_type == "roe.action");
    CHECK((*trail)[0].payload.to_string().find("decision=ALLOWED") != string::npos);
    CHECK((*trail)[2].payload.to_string().find("decision=DENIED_EXCLUDED_TARGET") != string::npos);
    CHECK((*trail)[7].event_type == "roe.kill_switch");
    CHECK((*trail)[7].payload.to_string().find("CISO requested immediate pause") != string::npos);
    CHECK((*trail)[8].payload.to_string().find("decision=DENIED_HALTED") != string::npos);
}

} // namespace

int main() {
    test_engagement_guard_governance_and_kill_switch();
    return 0;
}
