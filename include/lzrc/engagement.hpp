#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lzrc/crypto.hpp"
#include "lzrc/error.hpp"
#include "lzrc/ledger.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/secure.hpp"

namespace lzrc {

using namespace std;

enum class ActionDecision : uint8_t {
    allowed = 0,
    denied_halted = 1,
    denied_not_started = 2,
    denied_expired = 3,
    denied_excluded_target = 4,
    denied_out_of_scope = 5,
};

[[nodiscard]] string_view action_decision_name(ActionDecision decision) noexcept;

// Rules-of-Engagement (RoE) charter governing an authorized security assessment.
struct EngagementCharter {
    string engagement_id{};
    string client_org{};
    uint64_t not_before{0};
    uint64_t expires_at{0}; // must be > not_before
    vector<string> allowed_targets{};  // exact host/IP or "*.domain.tld"
    vector<string> excluded_targets{}; // always takes precedence over allowed_targets
    MlKemPublicKey auditor_public_key{};
};

struct ActionResult {
    ActionDecision decision{ActionDecision::denied_out_of_scope};
    Digest256 ledger_root{};
};

// Runtime safety and governance guard for authorized security operations.
// Enforces engagement time windows, allowlists/exclusions, and an authenticated
// PQ emergency kill-switch while logging every decision into a tamper-evident
// ML-KEM-1024 encrypted AuditLedger for the client/blue-team auditor.
class EngagementGuard {
public:
    [[nodiscard]] static Result<EngagementGuard> create(EngagementCharter charter);

    // Evaluates whether (target, action_type) is permitted at current_time,
    // appends an encrypted tamper-evident record to the engagement ledger, and
    // returns the decision plus updated chain root.
    [[nodiscard]] Result<ActionResult> authorize_action(string_view target,
                                                        string_view action_type,
                                                        uint64_t current_time,
                                                        string_view detail = {});

    // Issues an authenticated ML-KEM-1024 emergency kill-switch token bound to
    // engagement_id so an engagement lead or client CISO can halt operations.
    [[nodiscard]] static Result<SecureVector> issue_kill_switch(
        span<const byte> operator_public_key,
        string_view engagement_id,
        uint64_t issued_at,
        string_view reason);

    // Verifies a kill-switch token, transitions the guard into halted state,
    // and records the halt event in the encrypted audit ledger.
    [[nodiscard]] Result<Digest256> apply_kill_switch(span<const byte> operator_secret_key,
                                                      span<const byte> kill_switch_token,
                                                      uint64_t current_time);

    [[nodiscard]] bool is_halted() const noexcept { return halted_; }
    [[nodiscard]] const string& halt_reason() const noexcept { return halt_reason_; }
    [[nodiscard]] const EngagementCharter& charter() const noexcept { return charter_; }
    [[nodiscard]] const AuditLedger& ledger() const noexcept { return ledger_; }
    [[nodiscard]] const Digest256& ledger_root() const noexcept { return ledger_.root_hash(); }

private:
    EngagementGuard(EngagementCharter charter);

    EngagementCharter charter_{};
    AuditLedger ledger_{};
    bool halted_{false};
    string halt_reason_{};
};

} // namespace lzrc
