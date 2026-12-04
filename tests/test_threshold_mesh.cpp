#include <cstring>
#include <thread>
#include <vector>

#include "lzrc/mesh.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/threshold.hpp"
#include "lzrc/transport.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

void test_threshold_3_of_5_custody_and_pq_sealing() {
    // 1. Split a full 3,168-byte ML-KEM-1024 secret key (or blockchain validator master key) 3-of-5
    auto master_kp = mlkem1024_generate();
    CHECK(master_kp.has_value());

    // 5 independent guardian devices / operators
    vector<MlKemKeyPair> guardians;
    vector<span<const byte>> guardian_pks;
    guardians.reserve(5);
    for (int i = 0; i < 5; ++i) {
        auto g = mlkem1024_generate();
        CHECK(g.has_value());
        guardians.push_back(move(*g));
    }
    for (const auto& g : guardians) {
        guardian_pks.push_back(g.public_key);
    }

    auto sealed_shares = seal_threshold_shares(
        master_kp->secret_key.as_span(), 3, guardian_pks, "validator-quorum-2026");
    CHECK(sealed_shares.has_value());
    CHECK(sealed_shares->size() == 5);

    // Wrong guardian cannot open another guardian's share
    CHECK(!open_threshold_share(
               guardians[1].secret_key.as_span(), (*sealed_shares)[0].as_span(), "validator-quorum-2026")
               .has_value());

    // Open 3 distinct guardians (indices 0, 2, 4) -> recovers exact 3,168-byte secret key
    auto s0 = open_threshold_share(guardians[0].secret_key.as_span(), (*sealed_shares)[0].as_span(), "validator-quorum-2026");
    auto s2 = open_threshold_share(guardians[2].secret_key.as_span(), (*sealed_shares)[2].as_span(), "validator-quorum-2026");
    auto s4 = open_threshold_share(guardians[4].secret_key.as_span(), (*sealed_shares)[4].as_span(), "validator-quorum-2026");
    CHECK(s0.has_value() && s2.has_value() && s4.has_value());

    // 2 shares (K - 1) must fail to reconstruct
    vector<ThresholdShare> insufficient = {*s0, *s2};
    CHECK_MESSAGE(!recover_secret(insufficient).has_value(), "K-1 shares must not recover secret");

    // Duplicate shares (s0, s0, s2) must fail (only 2 distinct indices)
    vector<ThresholdShare> duplicated = {*s0, *s0, *s2};
    CHECK_MESSAGE(!recover_secret(duplicated).has_value(), "duplicate shares must not satisfy threshold");

    // Valid quorum {0, 2, 4} recovers exact secret
    vector<ThresholdShare> quorum_a = {*s0, *s2, *s4};
    auto recovered_a = recover_secret(quorum_a);
    CHECK(recovered_a.has_value());
    CHECK(recovered_a->size() == mlkem1024_secret_key_bytes);
    CHECK(memcmp(recovered_a->data(), master_kp->secret_key.data(), mlkem1024_secret_key_bytes) == 0);

    // Different quorum {1, 3, 4} also recovers exact secret
    auto s1 = open_threshold_share(guardians[1].secret_key.as_span(), (*sealed_shares)[1].as_span(), "validator-quorum-2026");
    auto s3 = open_threshold_share(guardians[3].secret_key.as_span(), (*sealed_shares)[3].as_span(), "validator-quorum-2026");
    CHECK(s1.has_value() && s3.has_value());
    vector<ThresholdShare> quorum_b = {*s1, *s3, *s4};
    auto recovered_b = recover_secret(quorum_b);
    CHECK(recovered_b.has_value());
    CHECK(memcmp(recovered_b->data(), master_kp->secret_key.data(), mlkem1024_secret_key_bytes) == 0);

    // Tampering with 1 byte in a share fails SHA-256 commitment verification
    ThresholdShare corrupted = *s4;
    corrupted.data.data()[17] ^= byte{0x01};
    vector<ThresholdShare> bad_quorum = {*s0, *s2, corrupted};
    CHECK_MESSAGE(!recover_secret(bad_quorum).has_value(), "corrupted share must fail commitment check");
}

void test_mutual_device_mesh_over_tcp() {
    auto node_a = mlkem1024_generate();
    auto node_b = mlkem1024_generate();
    auto rogue = mlkem1024_generate();
    CHECK(node_a.has_value() && node_b.has_value() && rogue.has_value());

    DeviceRegistry registry;
    CHECK(registry.add_peer("validator-node-a", node_a->public_key).has_value());

    // 1. Legitimate mutual ML-KEM-1024 handshake over live TCP
    {
        auto listener = TcpListener::bind("127.0.0.1", 0);
        CHECK(listener.has_value());

        bool srv_ok = false;
        string identified_peer;
        thread srv([&] {
            auto raw = listener->accept_raw(5000);
            if (!raw) return;
            auto ch = MutualChannel::accept(move(*raw), node_b->secret_key.as_span(), registry);
            if (!ch) return;
            identified_peer = ch->peer_id();
            auto m = ch->receive();
            if (!m || m->to_string() != "block-proposal:#842100") return;
            if (!ch->send_text("attestation:signed")) return;
            srv_ok = true;
        });

        auto raw_cli = connect_tcp_raw("127.0.0.1", listener->local_port(), 5000);
        CHECK(raw_cli.has_value());
        auto ch_cli = MutualChannel::connect(
            move(*raw_cli), node_a->public_key, node_a->secret_key.as_span(), node_b->public_key);
        CHECK(ch_cli.has_value());
        CHECK(ch_cli->send_text("block-proposal:#842100").has_value());
        auto reply = ch_cli->receive();
        CHECK(reply.has_value() && reply->to_string() == "attestation:signed");

        srv.join();
        CHECK(srv_ok);
        CHECK(identified_peer == "validator-node-a");
    }

    // 2. Unauthorized / rogue device rejected by DeviceRegistry allowlist
    {
        auto listener = TcpListener::bind("127.0.0.1", 0);
        CHECK(listener.has_value());

        bool srv_rejected = false;
        thread srv([&] {
            auto raw = listener->accept_raw(2000);
            if (!raw) return;
            auto ch = MutualChannel::accept(move(*raw), node_b->secret_key.as_span(), registry);
            srv_rejected = !ch.has_value();
        });

        auto raw_cli = connect_tcp_raw("127.0.0.1", listener->local_port(), 2000);
        CHECK(raw_cli.has_value());
        auto ch_cli = MutualChannel::connect(
            move(*raw_cli), rogue->public_key, rogue->secret_key.as_span(), node_b->public_key);
        CHECK_MESSAGE(!ch_cli.has_value(), "rogue device not in allowlist must be rejected");
        srv.join();
        CHECK(srv_rejected);
    }

    // 3. Impersonation attack: rogue claims node_a's public key fingerprint without node_a's secret key
    {
        auto listener = TcpListener::bind("127.0.0.1", 0);
        CHECK(listener.has_value());

        bool srv_rejected = false;
        thread srv([&] {
            auto raw = listener->accept_raw(2000);
            if (!raw) return;
            auto ch = MutualChannel::accept(move(*raw), node_b->secret_key.as_span(), registry);
            srv_rejected = !ch.has_value();
        });

        auto raw_cli = connect_tcp_raw("127.0.0.1", listener->local_port(), 2000);
        CHECK(raw_cli.has_value());
        // Rogue presents node_a->public_key but only holds rogue->secret_key
        auto ch_cli = MutualChannel::connect(
            move(*raw_cli), node_a->public_key, rogue->secret_key.as_span(), node_b->public_key);
        CHECK_MESSAGE(!ch_cli.has_value(), "impersonator lacking peer secret key must fail mutual confirmation");
        srv.join();
        CHECK(srv_rejected);
    }
}

} // namespace

int main() {
    test_threshold_3_of_5_custody_and_pq_sealing();
    test_mutual_device_mesh_over_tcp();
    return lzrc::test::summary("test_threshold_mesh");
}
