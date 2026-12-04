#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "lzrc/base64.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/envelope.hpp"
#include "lzrc/error.hpp"
#include "lzrc/license.hpp"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/binary_envelope.hpp"
#include "lzrc/secure.hpp"
#include "lzrc/session.hpp"
#include "lzrc/strings.hpp"
#include "lzrc/transport.hpp"
#include "lzrc/vault.hpp"

using namespace lzrc;
using namespace std;

namespace {

span<const byte> as_bytes(string_view text) noexcept {
    return span<const byte>(reinterpret_cast<const byte*>(text.data()), text.size());
}

string error_text(const Error& error) {
    string text(error_code_name(error.code()));
    text += ": ";
    text += error.message();
    return text;
}

int report(const Error& error) {
    cerr << "error: " << error_text(error) << '\n';
    return 1;
}

bool read_file(const filesystem::path& path, SecureVector& output) {
    ifstream input(path, ios::binary);
    if (!input) {
        return false;
    }
    input.seekg(0, ios::end);
    const streamoff size = input.tellg();
    input.seekg(0, ios::beg);
    if (size < 0) {
        return false;
    }
    output.resize(static_cast<size_t>(size));
    if (size != 0) {
        input.read(reinterpret_cast<char*>(output.data()), size);
        if (input.gcount() != size) {
            return false;
        }
    }
    return true;
}

bool write_file(const filesystem::path& path, span<const byte> data) {
    ofstream output(path, ios::binary | ios::trunc);
    if (!output) {
        return false;
    }
    if (!data.empty()) {
        output.write(reinterpret_cast<const char*>(data.data()), static_cast<streamsize>(data.size()));
    }
    return output.good();
}

bool write_text_file(const filesystem::path& path, string_view data) {
    return write_file(path, as_bytes(data));
}

void usage() {
    cout <<
        "lzrc-mlkem 1.0.0\n"
        "\n"
        "Usage: lzrc <command> [options]\n"
        "\n"
        "Commands:\n"
        "  keygen       --public <pk> --secret <sk> [--seed <file>]\n"
        "  fingerprint  --key <pk>\n"
        "  seal         --key <pk> --in <file> --out <file> [--label <text>] [--binary-envelope]\n"
        "  open         --key <sk> --in <file> --out <file> [--label <text>] [--binary-envelope]\n"
        "  seal-text    --key <pk> --text <text> [--label <text>] [--hex]\n"
        "  open-text    --key <sk> --blob <hex|base64> [--label <text>]\n"
        "  protect        --key <pk> --text <text> [--label <text>] [--cpp <name>] [--out <file>]\n"
        "  license-issue  --key <pk> --product <id> --customer <id> [--device <id>] [--expires <unix>] [--features <hex>] [--meta <text>] --out <file>\n"
        "  license-verify --key <sk> --in <file> --product <id> [--device <id>] [--features <hex>]\n"
        "  vault-pack     --key <pk> --in <file> --name <entry> --out <file> [--label <text>]\n"
        "  vault-unpack   --key <sk> --in <file> --name <entry> --out <file> [--license <file> --product <id> --device <id>] [--label <text>]\n"
        "  vault-list     --key <sk> --in <file> [--label <text>]\n"
        "  serve          --key <sk> --listen <host:port>\n"
        "  connect        --key <pk> --host <host:port> --message <text>\n"
        "  session-demo   --iterations <n>\n"
        "\n"
        "Examples:\n"
        "  lzrc keygen --public recipient.pk --secret recipient.sk\n"
        "  lzrc seal --key recipient.pk --in artifact.bin --out artifact.lzrc --binary-envelope\n"
        "  lzrc open --key recipient.sk --in artifact.lzrc --out artifact.bin --binary-envelope\n";
}

map<string, string> parse_options(int argc, char** argv, int start) {
    map<string, string> options;
    for (int index = start; index < argc; ++index) {
        string argument = argv[index];
        if (argument.rfind("--", 0) != 0) {
            continue;
        }
        const string name = argument.substr(2);
        if (name == "hex" || name == "binary-envelope" || name == "base64") {
            options[name] = "1";
            continue;
        }
        if (index + 1 < argc) {
            options[name] = argv[++index];
        } else {
            options[name] = "";
        }
    }
    return options;
}

bool has(const map<string, string>& options, string_view name) {
    return options.contains(string(name));
}

string get(const map<string, string>& options, string_view name, string_view fallback = {}) {
    const auto found = options.find(string(name));
    return found == options.end() ? string(fallback) : found->second;
}

int command_keygen(const map<string, string>& options) {
    const string public_path = get(options, "public");
    const string secret_path = get(options, "secret");
    if (public_path.empty() || secret_path.empty()) {
        cerr << "error: keygen requires --public and --secret\n";
        return 2;
    }

    Result<MlKemKeyPair> pair = unexpected(Error(ErrorCode::internal_error, "no key generated"));
    if (has(options, "seed")) {
        SecureVector seed;
        if (!read_file(get(options, "seed"), seed)) {
            cerr << "error: cannot read seed file\n";
            return 1;
        }
        pair = mlkem1024_from_seed(seed.as_span());
    } else {
        pair = mlkem1024_generate();
    }
    if (!pair) {
        return report(pair.error());
    }

    if (!write_file(public_path, span<const byte>(pair->public_key.data(), pair->public_key.size()))) {
        cerr << "error: cannot write public key\n";
        return 1;
    }
    if (!write_file(secret_path, pair->secret_key.as_span())) {
        cerr << "error: cannot write secret key\n";
        return 1;
    }

    const Digest256 fingerprint = mlkem1024_fingerprint(
        span<const byte>(pair->public_key.data(), pair->public_key.size()));
    cout << "public key:  " << public_path << " (1568 bytes)\n";
    cout << "secret key:  " << secret_path << " (3168 bytes)\n";
    cout << "fingerprint: " << hex_encode(span<const byte>(fingerprint.data(), fingerprint.size())) << '\n';
    return 0;
}

int command_fingerprint(const map<string, string>& options) {
    SecureVector key;
    if (!read_file(get(options, "key"), key)) {
        cerr << "error: cannot read public key\n";
        return 1;
    }
    if (key.size() != mlkem1024_public_key_bytes) {
        cerr << "error: public key must be 1568 bytes\n";
        return 1;
    }
    if (!mlkem1024_validate_public_key(key.as_span())) {
        cerr << "error: public key is not canonically encoded\n";
        return 1;
    }
    const Digest256 fingerprint = mlkem1024_fingerprint(key.as_span());
    cout << hex_encode(span<const byte>(fingerprint.data(), fingerprint.size())) << '\n';
    return 0;
}

int command_seal_or_open(const map<string, string>& options, bool open_mode) {
    const bool binary_envelope_mode = has(options, "binary-envelope");
    const string key_path = get(options, "key");
    const string input_path = get(options, "in");
    const string output_path = get(options, "out");
    const string label = get(options, "label");
    if (key_path.empty() || input_path.empty() || output_path.empty()) {
        cerr << "error: command requires --key, --in and --out\n";
        return 2;
    }

    SecureVector key;
    SecureVector input;
    if (!read_file(key_path, key)) {
        cerr << "error: cannot read key file\n";
        return 1;
    }
    if (!read_file(input_path, input)) {
        cerr << "error: cannot read input file\n";
        return 1;
    }

    auto transform = [&]() -> Result<SecureVector> {
        if (open_mode) {
            if (binary_envelope_mode) {
                return open_binary_envelope(key.as_span(), input.as_span(), as_bytes(label));
            }
            return open_envelope(key.as_span(), input.as_span(), as_bytes(label));
        }
        if (binary_envelope_mode) {
            return seal_binary_envelope(key.as_span(), input.as_span(), as_bytes(label));
        }
        return seal_envelope(key.as_span(), input.as_span(), as_bytes(label));
    };

    auto result = transform();
    if (!result) {
        return report(result.error());
    }
    if (!write_file(output_path, result->as_span())) {
        cerr << "error: cannot write output file\n";
        return 1;
    }
    cout << (open_mode ? "opened " : "sealed ") << input.size() << " bytes into " << result->size() << " bytes\n";
    return 0;
}

int command_seal_text(const map<string, string>& options) {
    SecureVector key;
    if (!read_file(get(options, "key"), key)) {
        cerr << "error: cannot read public key\n";
        return 1;
    }
    const string text = get(options, "text");
    const string label = get(options, "label");
    auto sealed = seal_text(key.as_span(), text, label);
    if (!sealed) {
        return report(sealed.error());
    }
    if (has(options, "hex")) {
        cout << hex_encode(sealed->as_span()) << '\n';
    } else {
        cout << base64_encode(sealed->as_span()) << '\n';
    }
    return 0;
}

int command_open_text(const map<string, string>& options) {
    SecureVector key;
    if (!read_file(get(options, "key"), key)) {
        cerr << "error: cannot read secret key\n";
        return 1;
    }
    const string blob = get(options, "blob");
    const string label = get(options, "label");
    auto decoded = has(options, "base64") ? base64_decode(blob) : hex_decode(blob);
    if (!decoded) {
        return report(decoded.error());
    }
    auto opened = open_text(key.as_span(), decoded->as_span(), label);
    if (!opened) {
        return report(opened.error());
    }
    cout << opened->to_string() << '\n';
    return 0;
}

int command_protect(const map<string, string>& options) {
    SecureVector key;
    if (!read_file(get(options, "key"), key)) {
        cerr << "error: cannot read public key\n";
        return 1;
    }
    const string text = get(options, "text");
    const string label = get(options, "label");
    const string identifier = get(options, "cpp");
    const string output_path = get(options, "out");

    if (!identifier.empty()) {
        auto source = protect_string_as_cpp_source(key.as_span(), text, identifier, label);
        if (!source) {
            return report(source.error());
        }
        if (!output_path.empty()) {
            if (!write_text_file(output_path, *source)) {
                cerr << "error: cannot write source file\n";
                return 1;
            }
            cout << "wrote " << output_path << '\n';
        } else {
            cout << *source;
        }
        return 0;
    }

    auto sealed = protect_string(key.as_span(), text, label);
    if (!sealed) {
        return report(sealed.error());
    }
    const string encoded = hex_encode(sealed->as_span());
    if (!output_path.empty()) {
        if (!write_text_file(output_path, encoded + "\n")) {
            cerr << "error: cannot write protected string\n";
            return 1;
        }
        cout << "wrote " << output_path << '\n';
    } else {
        cout << encoded << '\n';
    }
    return 0;
}

int command_session_demo(const map<string, string>& options) {
    size_t iterations = 1;
    if (has(options, "iterations")) {
        iterations = static_cast<size_t>(stoull(get(options, "iterations")));
    }

    auto pair = mlkem1024_generate();
    if (!pair) {
        return report(pair.error());
    }
    const span<const byte> public_key(pair->public_key.data(), pair->public_key.size());
    const span<const byte> secret_key = pair->secret_key.as_span();

    for (size_t iteration = 0; iteration < iterations; ++iteration) {
        auto offer = SessionFactory::initiate(public_key);
        if (!offer) {
            return report(offer.error());
        }
        auto accepted = SessionFactory::accept(secret_key, offer->hello.as_span());
        if (!accepted) {
            return report(accepted.error());
        }
        auto finished = offer->session.finish(accepted->reply.as_span());
        if (!finished) {
            return report(finished.error());
        }

        string message = "session message " + to_string(iteration);
        auto record = offer->session.send_text(message);
        if (!record) {
            return report(record.error());
        }
        auto received = accepted->session.receive(record->as_span());
        if (!received) {
            return report(received.error());
        }
        if (received->to_string() != message) {
            cerr << "error: session plaintext mismatch\n";
            return 1;
        }

        auto reply = accepted->session.send_text("acknowledged");
        if (!reply) {
            return report(reply.error());
        }
        auto reply_received = offer->session.receive(reply->as_span());
        if (!reply_received) {
            return report(reply_received.error());
        }
        if (reply_received->to_string() != "acknowledged") {
            cerr << "error: session reply mismatch\n";
            return 1;
        }
    }
    cout << "session demo completed " << iterations << " iteration(s)\n";
    return 0;
}

uint64_t parse_u64_option(const map<string, string>& options, const string& key, int base = 10) {
    auto it = options.find(key);
    if (it == options.end() || it->second.empty()) {
        return 0;
    }
    return stoull(it->second, nullptr, base);
}

int command_license_issue(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto prod_it = options.find("product");
    auto cust_it = options.find("customer");
    auto out_it = options.find("out");
    if (key_it == options.end() || prod_it == options.end() ||
        cust_it == options.end() || out_it == options.end()) {
        cerr << "error: license-issue requires --key, --product, --customer, and --out\n";
        return 2;
    }
    SecureVector public_key;
    if (!read_file(key_it->second, public_key)) {
        cerr << "error: failed to read public key\n";
        return 1;
    }
    License license;
    license.product_id = prod_it->second;
    license.customer_id = cust_it->second;
    if (auto it = options.find("device"); it != options.end()) license.device_id = it->second;
    if (auto it = options.find("meta"); it != options.end()) license.metadata = it->second;
    license.issued_at = parse_u64_option(options, "issued", 10);
    license.not_before = parse_u64_option(options, "not-before", 10);
    license.expires_at = parse_u64_option(options, "expires", 10);
    license.features = parse_u64_option(options, "features", 16);

    auto token = issue_license(public_key.as_span(), license);
    if (!token) {
        return report(token.error());
    }
    if (!write_file(out_it->second, token->as_span())) {
        cerr << "error: failed to write license file\n";
        return 1;
    }
    cout << "issued license token (" << token->size() << " bytes)\n";
    return 0;
}

int command_license_verify(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto in_it = options.find("in");
    auto prod_it = options.find("product");
    if (key_it == options.end() || in_it == options.end() || prod_it == options.end()) {
        cerr << "error: license-verify requires --key, --in, and --product\n";
        return 2;
    }
    SecureVector secret_key;
    SecureVector token;
    if (!read_file(key_it->second, secret_key) || !read_file(in_it->second, token)) {
        cerr << "error: failed to read secret key or license token\n";
        return 1;
    }
    const string device = options.contains("device") ? options.at("device") : "";
    const uint64_t required = parse_u64_option(options, "features", 16);
    const uint64_t now = parse_u64_option(options, "now", 10);

    auto verified = verify_license(secret_key.as_span(), token.as_span(), prod_it->second, device, now, required);
    if (!verified) {
        return report(verified.error());
    }
    cout << "valid license: product=" << verified->product_id
         << " customer=" << verified->customer_id
         << " expires=" << verified->expires_at
         << " features=0x" << hex << verified->features << dec << '\n';
    return 0;
}

int command_vault_pack(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto in_it = options.find("in");
    auto name_it = options.find("name");
    auto out_it = options.find("out");
    if (key_it == options.end() || in_it == options.end() ||
        name_it == options.end() || out_it == options.end()) {
        cerr << "error: vault-pack requires --key, --in, --name, and --out\n";
        return 2;
    }
    SecureVector public_key;
    SecureVector data;
    if (!read_file(key_it->second, public_key) || !read_file(in_it->second, data)) {
        cerr << "error: failed to read public key or input asset\n";
        return 1;
    }
    const string label = options.contains("label") ? options.at("label") : "";
    vector<VaultEntry> entries;
    entries.push_back(VaultEntry{name_it->second, move(data)});
    auto sealed = seal_vault(public_key.as_span(), entries, label);
    if (!sealed) {
        return report(sealed.error());
    }
    if (!write_file(out_it->second, sealed->as_span())) {
        cerr << "error: failed to write vault file\n";
        return 1;
    }
    cout << "packed vault (" << sealed->size() << " bytes)\n";
    return 0;
}

int command_vault_unpack(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto in_it = options.find("in");
    auto name_it = options.find("name");
    auto out_it = options.find("out");
    if (key_it == options.end() || in_it == options.end() ||
        name_it == options.end() || out_it == options.end()) {
        cerr << "error: vault-unpack requires --key, --in, --name, and --out\n";
        return 2;
    }
    SecureVector secret_key;
    SecureVector sealed;
    if (!read_file(key_it->second, secret_key) || !read_file(in_it->second, sealed)) {
        cerr << "error: failed to read secret key or vault file\n";
        return 1;
    }
    const string label = options.contains("label") ? options.at("label") : "";
    Result<SecureVector> opened = unexpected(Error(ErrorCode::internal_error, "uninitialized"));

    if (auto lic_it = options.find("license"); lic_it != options.end()) {
        auto prod_it = options.find("product");
        if (prod_it == options.end()) {
            cerr << "error: --license requires --product\n";
            return 2;
        }
        SecureVector token;
        if (!read_file(lic_it->second, token)) {
            cerr << "error: failed to read license file\n";
            return 1;
        }
        const string device = options.contains("device") ? options.at("device") : "";
        const uint64_t required = parse_u64_option(options, "features", 16);
        const uint64_t now = parse_u64_option(options, "now", 10);
        opened = open_licensed_vault_entry(secret_key.as_span(),
                                           sealed.as_span(),
                                           name_it->second,
                                           token.as_span(),
                                           prod_it->second,
                                           device,
                                           now,
                                           required,
                                           label);
    } else {
        opened = open_vault_entry(secret_key.as_span(), sealed.as_span(), name_it->second, label);
    }
    if (!opened) {
        return report(opened.error());
    }
    if (!write_file(out_it->second, opened->as_span())) {
        cerr << "error: failed to write output asset\n";
        return 1;
    }
    cout << "unpacked " << name_it->second << " (" << opened->size() << " bytes)\n";
    return 0;
}

int command_vault_list(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto in_it = options.find("in");
    if (key_it == options.end() || in_it == options.end()) {
        cerr << "error: vault-list requires --key and --in\n";
        return 2;
    }
    SecureVector secret_key;
    SecureVector sealed;
    if (!read_file(key_it->second, secret_key) || !read_file(in_it->second, sealed)) {
        cerr << "error: failed to read secret key or vault file\n";
        return 1;
    }
    const string label = options.contains("label") ? options.at("label") : "";
    auto entries = list_vault(secret_key.as_span(), sealed.as_span(), label);
    if (!entries) {
        return report(entries.error());
    }
    for (const auto& entry : *entries) {
        cout << entry.name << '\t' << entry.size << '\n';
    }
    return 0;
}

bool split_host_port(string_view spec, string& host, uint16_t& port) {
    const size_t colon = spec.rfind(':');
    if (colon == string_view::npos || colon == 0 || colon + 1 >= spec.size()) {
        return false;
    }
    host = string(spec.substr(0, colon));
    const unsigned long parsed = stoul(string(spec.substr(colon + 1)));
    if (parsed > 65535UL) {
        return false;
    }
    port = static_cast<uint16_t>(parsed);
    return true;
}

int command_serve(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto listen_it = options.find("listen");
    if (key_it == options.end() || listen_it == options.end()) {
        cerr << "error: serve requires --key and --listen <host:port>\n";
        return 2;
    }
    string host;
    uint16_t port = 0;
    if (!split_host_port(listen_it->second, host, port)) {
        cerr << "error: invalid --listen address\n";
        return 2;
    }
    SecureVector secret_key;
    if (!read_file(key_it->second, secret_key)) {
        cerr << "error: failed to read secret key\n";
        return 1;
    }
    auto listener = TcpListener::bind(host, port);
    if (!listener) return report(listener.error());
    cout << "listening on " << host << ":" << listener->local_port() << "\n" << flush;

    auto channel = listener->accept_secure(secret_key.as_span());
    if (!channel) return report(channel.error());

    auto msg = channel->receive();
    if (!msg) return report(msg.error());
    cout << msg->to_string() << '\n' << flush;

    auto ack = channel->send_text("ok:" + msg->to_string());
    if (!ack) return report(ack.error());
    return 0;
}

int command_connect(const map<string, string>& options) {
    auto key_it = options.find("key");
    auto host_it = options.find("host");
    auto msg_it = options.find("message");
    if (key_it == options.end() || host_it == options.end() || msg_it == options.end()) {
        cerr << "error: connect requires --key, --host <host:port>, and --message <text>\n";
        return 2;
    }
    string host;
    uint16_t port = 0;
    if (!split_host_port(host_it->second, host, port)) {
        cerr << "error: invalid --host address\n";
        return 2;
    }
    SecureVector public_key;
    if (!read_file(key_it->second, public_key)) {
        cerr << "error: failed to read public key\n";
        return 1;
    }
    auto channel = connect_tcp_secure(host, port, public_key.as_span());
    if (!channel) return report(channel.error());

    auto sent = channel->send_text(msg_it->second);
    if (!sent) return report(sent.error());

    auto reply = channel->receive();
    if (!reply) return report(reply.error());
    cout << reply->to_string() << '\n';
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const string command = argv[1];
    if (command == "--help" || command == "-h" || command == "help") {
        usage();
        return 0;
    }
    if (command == "--version" || command == "version") {
        cout << "lzrc-mlkem 1.0.0\n";
        return 0;
    }

    const map<string, string> options = parse_options(argc, argv, 2);

    if (command == "keygen") return command_keygen(options);
    if (command == "fingerprint") return command_fingerprint(options);
    if (command == "seal") return command_seal_or_open(options, false);
    if (command == "open") return command_seal_or_open(options, true);
    if (command == "seal-text") return command_seal_text(options);
    if (command == "open-text") return command_open_text(options);
    if (command == "protect") return command_protect(options);
    if (command == "license-issue") return command_license_issue(options);
    if (command == "license-verify") return command_license_verify(options);
    if (command == "vault-pack") return command_vault_pack(options);
    if (command == "vault-unpack") return command_vault_unpack(options);
    if (command == "vault-list") return command_vault_list(options);
    if (command == "serve") return command_serve(options);
    if (command == "connect") return command_connect(options);
    if (command == "session-demo") return command_session_demo(options);

    cerr << "error: unknown command: " << command << '\n';
    usage();
    return 2;
}
