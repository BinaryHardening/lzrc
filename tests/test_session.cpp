#include "test.h"

#include <span>
#include <string>

#include "lzrc/mlkem1024.hpp"
#include "lzrc/session.hpp"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> bytes(string_view value) {
    return span<const byte>(reinterpret_cast<const byte*>(value.data()), value.size());
}

struct Pair {
    Session initiator;
    Session responder;
};

bool establish(Pair& pair, const MlKemKeyPair& keys) {
    auto offer = SessionFactory::initiate(span<const byte>(keys.public_key.data(), keys.public_key.size()));
    if (!offer) {
        return false;
    }
    auto accepted = SessionFactory::accept(keys.secret_key.as_span(), offer->hello.as_span());
    if (!accepted) {
        return false;
    }
    auto finished = offer->session.finish(accepted->reply.as_span());
    if (!finished) {
        return false;
    }
    pair.initiator = move(offer->session);
    pair.responder = move(accepted->session);
    return true;
}

void test_handshake_and_records() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    Pair pair{Session(), Session()};
    CHECK(establish(pair, *keys));
    CHECK(pair.initiator.established());
    CHECK(pair.responder.established());

    for (int index = 0; index < 8; ++index) {
        const string message = "client record " + to_string(index);
        auto record = pair.initiator.send_text(message);
        CHECK(record.has_value());
        if (!record) {
            return;
        }
        auto opened = pair.responder.receive(record->as_span());
        CHECK(opened.has_value());
        if (opened) {
            CHECK(opened->to_string() == message);
        }

        auto reply = pair.responder.send_text("server " + to_string(index));
        CHECK(reply.has_value());
        if (!reply) {
            return;
        }
        auto reply_opened = pair.initiator.receive(reply->as_span());
        CHECK(reply_opened.has_value());
        if (reply_opened) {
            CHECK(reply_opened->to_string() == "server " + to_string(index));
        }
    }
}

void test_replay_and_reorder_rejected() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    Pair pair{Session(), Session()};
    CHECK(establish(pair, *keys));

    auto first = pair.initiator.send_text("one");
    auto second = pair.initiator.send_text("two");
    CHECK(first.has_value() && second.has_value());
    if (!first || !second) {
        return;
    }
    CHECK(!pair.responder.receive(second->as_span()).has_value());
    // The rejected record did not advance the receive sequence.
    CHECK(pair.responder.receive(first->as_span()).has_value());
    CHECK(pair.responder.receive(second->as_span()).has_value());
    CHECK(!pair.responder.receive(second->as_span()).has_value());
}

void test_tampered_record_rejected() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    Pair pair{Session(), Session()};
    CHECK(establish(pair, *keys));

    auto record = pair.initiator.send_text("integrity");
    CHECK(record.has_value());
    if (!record) {
        return;
    }
    record->data()[record->size() - 1] ^= byte{0x01};
    CHECK(!pair.responder.receive(record->as_span()).has_value());
}

void test_handshake_rejects_bad_confirmation() {
    auto keys = mlkem1024_generate();
    CHECK(keys.has_value());
    if (!keys) {
        return;
    }
    auto offer = SessionFactory::initiate(span<const byte>(keys->public_key.data(), keys->public_key.size()));
    CHECK(offer.has_value());
    if (!offer) {
        return;
    }
    auto accepted = SessionFactory::accept(keys->secret_key.as_span(), offer->hello.as_span());
    CHECK(accepted.has_value());
    if (!accepted) {
        return;
    }
    SecureVector reply(accepted->reply.as_span());
    reply.data()[reply.size() - 1] ^= byte{0x01};
    CHECK(!offer->session.finish(reply.as_span()).has_value());
}

void test_handshake_rejects_wrong_key() {
    auto recipient = mlkem1024_generate();
    auto stranger = mlkem1024_generate();
    CHECK(recipient.has_value() && stranger.has_value());
    if (!recipient || !stranger) {
        return;
    }
    auto offer = SessionFactory::initiate(span<const byte>(recipient->public_key.data(), recipient->public_key.size()));
    CHECK(offer.has_value());
    if (!offer) {
        return;
    }
    // A responder cannot detect which public key the initiator used. The
    // mismatch is detected by the initiator when it verifies the confirmation.
    auto accepted = SessionFactory::accept(stranger->secret_key.as_span(), offer->hello.as_span());
    CHECK(accepted.has_value());
    if (!accepted) {
        return;
    }
    CHECK(!offer->session.finish(accepted->reply.as_span()).has_value());
}

} // namespace

int main() {
    test_handshake_and_records();
    test_replay_and_reorder_rejected();
    test_tampered_record_rejected();
    test_handshake_rejects_bad_confirmation();
    test_handshake_rejects_wrong_key();
    return lzrc::test::summary("test_session");
}
