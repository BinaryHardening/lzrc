#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "lzrc/mlkem1024.hpp"
#include "lzrc/shellcode.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view s) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(s.data()), s.size());
}

SecureVector sample_image() {
    const string text = string("MZ-synthetic-shellcode-", 3) + "\x90\x90\xC3";
    SecureVector image(as_bytes(text));
    return image;
}

void test_basic_round_trip_and_attacks() {
    auto kp = mlkem1024_generate();
    auto other = mlkem1024_generate();
    CHECK(kp.has_value() && other.has_value());

    const string marker = "\x60\x90\x90\xC3-shellcode-marker";
    auto sealed = seal_shellcode(kp->public_key, as_bytes(marker), ShellcodePolicy{});
    CHECK(sealed.has_value());
    CHECK(sealed->size() > marker.size());

    // Plaintext must not be present in the sealed blob.
    const auto blob = sealed->as_span();
    const auto needle = as_bytes(marker);
    CHECK(search(blob.begin(), blob.end(), needle.begin(), needle.end()) == blob.end());

    auto metadata = shellcode_inspect(sealed->as_span());
    CHECK(metadata.has_value());
    CHECK(metadata->flags == 0);
    CHECK(metadata->shellcode_bytes == marker.size());
    CHECK(metadata->engagement_id.empty());
    CHECK(metadata->not_before == 0);
    CHECK(metadata->expires_at == 0);

    ShellcodePolicy policy;
    policy.flags = 0;
    auto opened = open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 100);
    CHECK(opened.has_value());
    CHECK(opened->size() == marker.size());
    CHECK(memcmp(opened->data(), marker.data(), marker.size()) == 0);

    // Wrong recipient key.
    auto wrong_key = open_shellcode(other->secret_key.as_span(), sealed->as_span(), policy, 100);
    CHECK(!wrong_key.has_value());

    // Wrong AAD.
    auto wrong_aad = open_shellcode(kp->secret_key.as_span(),
                                    sealed->as_span(),
                                    policy,
                                    100,
                                    as_bytes("wrong-aad"));
    CHECK(!wrong_aad.has_value());

    // Flag mismatch.
    ShellcodePolicy wrong_flags;
    wrong_flags.flags = shellcode_flag_single_use;
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), wrong_flags, 100).has_value());

    // Tampered ciphertext.
    SecureVector tampered(sealed->as_span());
    tampered.data()[tampered.size() - 1] ^= byte{0x01};
    CHECK(!open_shellcode(kp->secret_key.as_span(), tampered.as_span(), policy, 100).has_value());

    // Tampered header metadata.
    SecureVector tampered_header(sealed->as_span());
    tampered_header.data()[12] ^= byte{0x01};
    CHECK(!open_shellcode(kp->secret_key.as_span(), tampered_header.as_span(), policy, 100).has_value());

    // Corrupt magic and truncated blobs are rejected before key use.
    SecureVector bad_magic(sealed->as_span());
    bad_magic.data()[0] ^= byte{0x01};
    CHECK(!open_shellcode(kp->secret_key.as_span(), bad_magic.as_span(), policy, 100).has_value());
    CHECK(!open_shellcode(kp->secret_key.as_span(), blob.first(8), policy, 100).has_value());
    CHECK(!shellcode_inspect(blob.first(8)).has_value());

    // Wrong-size key input is rejected.
    array<byte, 8> short_key{};
    CHECK(!open_shellcode(short_key, sealed->as_span(), policy, 100).has_value());
}

void test_environment_binding() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    ShellcodePolicy policy;
    policy.flags = shellcode_flag_env_bound;
    policy.engagement_id = "ENG-2026-042";
    policy.not_before = 1000;
    policy.expires_at = 2000;
    policy.claims = {
        {"domain", "lab.corp.internal"},
        {"host", "app-01"},
        {"os", "windows"},
    };

    const string image = "\x90\x90\xC3-environment-bound-image";
    auto sealed = seal_shellcode(kp->public_key, as_bytes(image), policy);
    CHECK(sealed.has_value());

    auto metadata = shellcode_inspect(sealed->as_span());
    CHECK(metadata.has_value());
    CHECK(metadata->flags == shellcode_flag_env_bound);
    CHECK(metadata->engagement_id == policy.engagement_id);
    CHECK(metadata->not_before == 1000);
    CHECK(metadata->expires_at == 2000);

    auto opened = open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 1500);
    CHECK(opened.has_value());
    CHECK(opened->to_string() == image);

    // Claim value mismatch.
    ShellcodePolicy wrong_claim = policy;
    wrong_claim.claims[1].second = "app-02";
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), wrong_claim, 1500).has_value());

    // Missing claim.
    ShellcodePolicy missing_claim = policy;
    missing_claim.claims.pop_back();
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), missing_claim, 1500).has_value());

    // Extra claim.
    ShellcodePolicy extra_claim = policy;
    extra_claim.claims.emplace_back("user", "operator");
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), extra_claim, 1500).has_value());

    // Wrong engagement.
    ShellcodePolicy wrong_engagement = policy;
    wrong_engagement.engagement_id = "ENG-2026-043";
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), wrong_engagement, 1500).has_value());

    // Not yet valid.
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 999).has_value());

    // Expired.
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 2001).has_value());

    // Boundary times are inclusive.
    CHECK(open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 1000).has_value());
    CHECK(open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 2000).has_value());

    // The opener may leave the sealing-time window unconstrained.
    ShellcodePolicy unconstrained = policy;
    unconstrained.not_before = 0;
    unconstrained.expires_at = 0;
    CHECK(open_shellcode(kp->secret_key.as_span(), sealed->as_span(), unconstrained, 1500).has_value());

    // Expected policy time mismatch.
    ShellcodePolicy wrong_time = policy;
    wrong_time.not_before = 1001;
    CHECK(!open_shellcode(kp->secret_key.as_span(), sealed->as_span(), wrong_time, 1500).has_value());

    // Env-bound requires binding inputs.
    ShellcodePolicy missing_binding;
    missing_binding.flags = shellcode_flag_env_bound;
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), missing_binding).has_value());

    ShellcodePolicy missing_claims;
    missing_claims.flags = shellcode_flag_env_bound;
    missing_claims.engagement_id = "ENG-2026-042";
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), missing_claims).has_value());

    ShellcodePolicy unbound_with_claims;
    unbound_with_claims.claims = policy.claims;
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), unbound_with_claims).has_value());

    ShellcodePolicy duplicate_claim = policy;
    duplicate_claim.claims.emplace_back("host", "app-02");
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), duplicate_claim).has_value());

    ShellcodePolicy empty_claim_key = policy;
    empty_claim_key.claims = {{"", "value"}};
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), empty_claim_key).has_value());

    ShellcodePolicy bad_window = policy;
    bad_window.not_before = 2000;
    CHECK(!seal_shellcode(kp->public_key, as_bytes(image), bad_window).has_value());
}

void test_single_use_and_image() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    ShellcodePolicy policy;
    policy.flags = shellcode_flag_single_use;
    SecureVector image = sample_image();
    auto sealed = seal_shellcode(kp->public_key, image.as_span(), policy);
    CHECK(sealed.has_value());

    auto first = open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 0);
    CHECK(first.has_value());
    CHECK(first->to_string() == image.to_string());

    auto replay = open_shellcode(kp->secret_key.as_span(), sealed->as_span(), policy, 0);
    CHECK(!replay.has_value());

    // A separate blob is unaffected by another blob's replay record.
    auto sealed_second = seal_shellcode(kp->public_key, image.as_span(), policy);
    CHECK(sealed_second.has_value());
    CHECK(open_shellcode(kp->secret_key.as_span(), sealed_second->as_span(), policy, 0).has_value());

    // Opening into executable guarded memory produces a read/execute page.
    ShellcodePolicy plain;
    auto sealed_image = seal_shellcode(kp->public_key, image.as_span(), plain);
    CHECK(sealed_image.has_value());
    auto executable = open_shellcode_image(kp->secret_key.as_span(), sealed_image->as_span(), plain, 0);
    CHECK(executable.has_value());
    CHECK(executable->size() == image.size());
    CHECK(executable->access_mode() == PageAccess::read_execute);
    CHECK(memcmp(executable->data(), image.data(), image.size()) == 0);
}

void test_size_and_argument_limits() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    SecureVector empty_input;
    CHECK(!seal_shellcode(kp->public_key, empty_input.as_span(), ShellcodePolicy{}).has_value());

    const byte fake_byte = byte{0x90};
    span<const byte> oversized(&fake_byte, shellcode_max_bytes + 1);
    CHECK(!seal_shellcode(kp->public_key, oversized, ShellcodePolicy{}).has_value());

    array<byte, 32> short_public_key{};
    CHECK(!seal_shellcode(short_public_key, as_bytes("image"), ShellcodePolicy{}).has_value());

    ShellcodePolicy unsupported_flags;
    unsupported_flags.flags = 0x80;
    CHECK(!seal_shellcode(kp->public_key, as_bytes("image"), unsupported_flags).has_value());
}

} // namespace

int main() {
    test_basic_round_trip_and_attacks();
    test_environment_binding();
    test_single_use_and_image();
    test_size_and_argument_limits();
    return lzrc::test::summary("test_shellcode");
}
