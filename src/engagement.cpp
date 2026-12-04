#include "lzrc/engagement.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "format.hpp"
#include "lzrc/envelope.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view kill_magic = "LZRCKIL1";
constexpr uint32_t kill_version = 1;

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

string to_lower_ascii(string_view s) {
    string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

// Matches either exact host/IP or strict wildcard domain suffix ("*.example.com").
bool target_matches_pattern(string_view target_lower, string_view pattern_raw) {
    const string pat = to_lower_ascii(pattern_raw);
    if (pat.empty()) {
        return false;
    }
    if (pat.size() >= 3U && pat[0] == '*' && pat[1] == '.') {
        const string_view suffix = string_view(pat).substr(1); // ".example.com"
        if (target_lower.size() <= suffix.size()) {
            return false;
        }
        return target_lower.compare(target_lower.size() - suffix.size(), suffix.size(), suffix) == 0;
    }
    return target_lower == pat;
}

bool target_in_list(string_view target_lower, const vector<string>& list) {
    for (const auto& entry : list) {
        if (target_matches_pattern(target_lower, entry)) {
            return true;
        }
    }
    return false;
}

string kill_switch_aad(string_view engagement_id) {
    string aad = "LZRC-ENGAGEMENT/v1/kill-switch|";
    aad += engagement_id;
    return aad;
}

} // namespace

string_view action_decision_name(ActionDecision decision) noexcept {
    switch (decision) {
    case ActionDecision::allowed: return "ALLOWED";
    case ActionDecision::denied_halted: return "DENIED_HALTED";
    case ActionDecision::denied_not_started: return "DENIED_NOT_STARTED";
    case ActionDecision::denied_expired: return "DENIED_EXPIRED";
    case ActionDecision::denied_excluded_target: return "DENIED_EXCLUDED_TARGET";
    case ActionDecision::denied_out_of_scope: return "DENIED_OUT_OF_SCOPE";
    }
    return "DENIED_UNKNOWN";
}

EngagementGuard::EngagementGuard(EngagementCharter charter)
    : charter_(move(charter)), ledger_(charter_.engagement_id) {}

Result<EngagementGuard> EngagementGuard::create(EngagementCharter charter) {
    if (charter.engagement_id.empty() || charter.engagement_id.size() > 128U) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid engagement_id"));
    }
    if (charter.client_org.empty() || charter.client_org.size() > 128U) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid client_org"));
    }
    if (charter.expires_at == 0 || charter.not_before >= charter.expires_at) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "engagement charter requires a valid [not_before, expires_at] window"));
    }
    if (charter.allowed_targets.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument,
                                "engagement charter must specify at least one allowed target"));
    }
    if (!mlkem1024_validate_public_key(charter.auditor_public_key)) {
        return unexpected(Error(ErrorCode::invalid_key, "invalid auditor ML-KEM-1024 public key"));
    }
    return EngagementGuard(move(charter));
}

Result<ActionResult> EngagementGuard::authorize_action(string_view target,
                                                       string_view action_type,
                                                       uint64_t current_time,
                                                       string_view detail) {
    if (target.empty() || action_type.empty()) {
        return unexpected(Error(ErrorCode::invalid_argument, "target and action_type must not be empty"));
    }

    const string target_lower = to_lower_ascii(target);
    ActionDecision decision = ActionDecision::allowed;

    if (halted_) {
        decision = ActionDecision::denied_halted;
    } else if (current_time < charter_.not_before) {
        decision = ActionDecision::denied_not_started;
    } else if (current_time > charter_.expires_at) {
        decision = ActionDecision::denied_expired;
    } else if (target_in_list(target_lower, charter_.excluded_targets)) {
        decision = ActionDecision::denied_excluded_target;
    } else if (!target_in_list(target_lower, charter_.allowed_targets)) {
        decision = ActionDecision::denied_out_of_scope;
    }

    string record = "decision=";
    record += action_decision_name(decision);
    record += "|target=";
    record += target;
    record += "|action=";
    record += action_type;
    if (!detail.empty()) {
        record += "|detail=";
        record += detail;
    }

    auto root = ledger_.append(charter_.auditor_public_key,
                               current_time,
                               "roe.action",
                               as_bytes(record));
    if (!root) return unexpected(root.error());

    return ActionResult{decision, *root};
}

Result<SecureVector> EngagementGuard::issue_kill_switch(span<const byte> operator_public_key,
                                                        string_view engagement_id,
                                                        uint64_t issued_at,
                                                        string_view reason) {
    if (engagement_id.empty() || engagement_id.size() > 128U) {
        return unexpected(Error(ErrorCode::invalid_argument, "invalid engagement_id"));
    }
    if (reason.empty() || reason.size() > 512U) {
        return unexpected(Error(ErrorCode::invalid_argument, "kill-switch reason must be 1..512 bytes"));
    }

    // Plaintext: magic(8) | ver(4) | issued_at(8) | id_len(4) | id | reason_len(4) | reason
    SecureVector plain(8 + 4 + 8 + 4 + engagement_id.size() + 4 + reason.size());
    size_t pos = 0;
    detail::put_magic(plain.data() + pos, kill_magic);
    pos += 8;
    detail::put_u32(plain.data() + pos, kill_version);
    pos += 4;
    detail::put_u64(plain.data() + pos, issued_at);
    pos += 8;
    detail::put_u32(plain.data() + pos, static_cast<uint32_t>(engagement_id.size()));
    pos += 4;
    memcpy(plain.data() + pos, engagement_id.data(), engagement_id.size());
    pos += engagement_id.size();
    detail::put_u32(plain.data() + pos, static_cast<uint32_t>(reason.size()));
    pos += 4;
    memcpy(plain.data() + pos, reason.data(), reason.size());

    const string aad = kill_switch_aad(engagement_id);
    return seal_envelope(operator_public_key, plain.as_span(), as_bytes(aad));
}

Result<Digest256> EngagementGuard::apply_kill_switch(span<const byte> operator_secret_key,
                                                     span<const byte> kill_switch_token,
                                                     uint64_t current_time) {
    const string aad = kill_switch_aad(charter_.engagement_id);
    auto opened = open_envelope(operator_secret_key, kill_switch_token, as_bytes(aad));
    if (!opened) {
        return unexpected(Error(ErrorCode::authentication_failed,
                                "kill-switch token authentication failed"));
    }

    const span<const byte> d = opened->as_span();
    constexpr size_t min_bytes = 8 + 4 + 8 + 4 + 4;
    if (d.size() < min_bytes || !detail::has_magic(d, kill_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "invalid kill-switch token header"));
    }
    size_t pos = 8;
    if (detail::get_u32(d.data() + pos) != kill_version) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported kill-switch version"));
    }
    pos += 4;
    const uint64_t issued_at = detail::get_u64(d.data() + pos);
    pos += 8;
    const uint32_t id_len = detail::get_u32(d.data() + pos);
    pos += 4;
    if (id_len == 0 || pos + id_len + 4U > d.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "malformed kill-switch engagement_id"));
    }
    const string_view token_id(reinterpret_cast<const char*>(d.data() + pos), id_len);
    pos += id_len;
    const uint32_t reason_len = detail::get_u32(d.data() + pos);
    pos += 4;
    if (reason_len == 0 || pos + reason_len != d.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "malformed kill-switch reason"));
    }
    if (token_id != charter_.engagement_id) {
        return unexpected(Error(ErrorCode::authentication_failed, "kill-switch engagement_id mismatch"));
    }

    const string reason(reinterpret_cast<const char*>(d.data() + pos), reason_len);
    halted_ = true;
    halt_reason_ = reason;

    string record = "issued_at=" + to_string(issued_at) + "|reason=" + reason;
    return ledger_.append(charter_.auditor_public_key,
                          current_time,
                          "roe.kill_switch",
                          as_bytes(record));
}

} // namespace lzrc
