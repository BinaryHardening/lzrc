![lzrc](assets/banner.svg)

# lzrc

`lzrc` is a C++23 post-quantum software protection library built around FIPS 203 ML-KEM-1024. It provides authenticated envelope encryption, build-time string protection, chunked payload sealing, a mutually keyed session protocol, a command-line tool, and a stable C ABI with bindings for Rust, Go, C#, and Python.

## Background and naming

The name `lzrc` comes from the research that motivated the library: a technical analysis of how the Lazarus Group used ML-KEM-1024 in Operation FlashHole to protect payload delivery against harvest-now-decrypt-later collection. The full technical research report, protocol breakdown, detection notes, and standalone C++23 usage example are published at:

https://github.com/x86byte/LZRC-MLKEM

`lzrc` is a defensive engineering response to that technique, not a reproduction of the malware tooling. Instead of combining bare block ciphers with raw KEM outputs, `lzrc` derives purpose-separated keys with HKDF-SHA-256, authenticates every message and record with ChaCha20-Poly1305, binds protocol headers and associated data into the authentication tag, and zeroizes secret buffers on release.

## Design overview

ML-KEM-1024 is used strictly as a key encapsulation mechanism (1,568-byte encapsulation key, 3,168-byte decapsulation key, 1,568-byte ciphertext, 32-byte shared secret). All symmetric protection is built on top of it:

- Key encapsulation: FIPS 203 ML-KEM-1024 validated against NIST ACVP test vectors.
- Key derivation: HKDF-SHA-256 with domain separation labels and transcript/ciphertext binding.
- Authenticated encryption: ChaCha20-Poly1305 (RFC 8439) with constant-time tag verification.
- Memory hygiene: `SecureVector` and fixed-size secret containers wipe memory before deallocation.
- C++23 style: standard library error handling with `std::expected` (`Result<T>`), `std::span`, and `using namespace std;` inside library namespaces and translation units to keep call sites concise.

## Capabilities

- Envelopes (`include/lzrc/envelope.hpp`): one-shot ML-KEM-1024 + HKDF-SHA-256 + ChaCha20-Poly1305 sealing for configurations, tokens, licenses, and small messages, with optional associated data.
- Hybrid X25519 + ML-KEM-1024 (`include/lzrc/hybrid.hpp`): zero-dependency constant-time RFC 7748 X25519 combined with FIPS 203 ML-KEM-1024 via an IND-CCA2 HKDF combiner (remains secure as long as either X25519 or ML-KEM-1024 holds, with low-order point rejection).
- Protected strings (`include/lzrc/strings.hpp`): build-time sealing of string literals and C++ source code generation (`protect_string_as_cpp_source`) so plaintext strings do not appear in compiled binaries.
- Chunked payloads (`include/lzrc/payload.hpp`): authenticated multi-chunk sealing for larger binaries, sections, or resource blobs with per-chunk nonces and final-chunk binding.
- Device-bound PQ licenses (`include/lzrc/license.hpp`): encrypted, authenticated software license entitlements bound to a product ID, optional device hash, validity window (`not_before` / `expires_at`), and 64-bit feature bitmask — keeping customer IDs, tiers, and flags confidential at rest.
- In-memory encrypted asset vault (`include/lzrc/vault.hpp`): multi-asset `.lzvault` container for AI model weights, shaders, plugins, or rulesets that unseals individual named assets directly into zeroizing RAM (`SecureVector`) without writing plaintext to disk, with optional license-gated opening (`open_licensed_vault_entry`).
- Sessions with PQ forward-secret rekeying (`include/lzrc/session.hpp`): responder-authenticated ML-KEM-1024 handshake producing separate directional traffic keys with monotonic sequence replay protection plus mid-session `rekey_initiate` / `rekey_accept` ratcheting for Post-Compromise Security.
- Post-quantum TCP and pipe transport (`include/lzrc/transport.hpp`): zero-dependency cross-platform framed encrypted channel (`SecureChannel`, `TcpListener`, `connect_tcp_secure`, and abstract `ByteStream` for OS pipes, Unix sockets, or IPC) with length-prefix DoS limits, socket timeouts against Slowloris stalls, active MITM detection, and replay rejection.
- Mutual PQ device-to-device mesh (`include/lzrc/mesh.hpp`): KEMTLS-style mutual ML-KEM-1024 authentication (`MutualChannel`, `DeviceRegistry`) where both peers prove secret-key possession against a pinned fingerprint allowlist — rejecting unauthorized nodes and impersonators for blockchain P2P meshes, IoT fleets, and isolated security infrastructure.
- Threshold K-of-N key custody (`include/lzrc/threshold.hpp`): constant-time GF(256) Shamir secret sharing with SHA-256 commitment verification and per-guardian ML-KEM-1024 share sealing (`seal_threshold_shares` / `open_threshold_share` / `recover_secret`) for validator seeds, root keys, and operator quorum recovery with no single point of compromise.
- Multi-recipient PQ broadcast encryption (`include/lzrc/group.hpp`): encrypts a payload once under a random 256-bit Content Encryption Key with ChaCha20-Poly1305 and wraps the CEK independently for up to 1,024 recipients' ML-KEM-1024 public keys (`group_seal` / `group_open` / `group_list_recipients`), binding the full recipient table hash into the payload AEAD AAD.
- Post-quantum tamper-evident audit ledger (`include/lzrc/ledger.hpp`): append-only, SHA-256 hash-chained, ML-KEM-1024 encrypted event log (`AuditLedger::append`, `AuditLedger::verify_and_open`) that detects entry deletion, reordering, modification, and tail truncation against an anchored root hash.
- Constant-time & adversarial verification (`tests/test_timing.cpp`, `tests/test_attacks.cpp`): automated Welch's t-test (`dudect`-style) on `constant_time_equal` and `mlkem1024_decapsulate` plus regression coverage for integer-overflow headers, chunk reordering/truncation, session reflection, oversized frames, and Slowloris stalls.
- C ABI (`include/lzrc/lzrc.h`): flat `extern "C"` interface with structured `lzrc_error` reporting and explicit buffer/session lifetime management.
- CLI (`tools/main.cpp`): `lzrc` binary for key generation, fingerprints, sealing and opening files or text, generating protected C++ string literals, issuing/verifying PQ licenses, packing/unpacking `.lzvault` containers, running encrypted TCP `serve`/`connect`, and session demos.

## Installation and building

Prebuilt release archives (headers, shared and static libraries, CMake package config, `lzrc` CLI, language bindings, and `SHA256SUMS.txt`) are published on GitHub Releases:

https://github.com/BinaryHardening/lzrc/releases

To build from source, clone the repository:

```sh
git clone https://github.com/BinaryHardening/lzrc.git
cd lzrc
```

Requirements:

- CMake 3.25 or newer
- A C++23 compiler (MSVC 2022 17.8+, GCC 13+, or Clang 17+ / Xcode 16+)

Configure, build, and run the C++ and CLI tests:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

To install headers, libraries, CLI, and CMake targets for downstream projects (`find_package(lzrc-mlkem REQUIRED)`):

```sh
cmake --install build --config Release --prefix /path/to/install
```

To enable AddressSanitizer and UndefinedBehaviorSanitizer on Linux or macOS:

```sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DLZRC_ENABLE_SANITIZERS=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
```

## CLI usage

Generate an ML-KEM-1024 key pair:

```sh
lzrc keygen --public recipient.pk --secret recipient.sk
```

Seal and open a payload file:

```sh
lzrc seal --key recipient.pk --in payload.bin --out payload.lzrc --label "release-1.0" --payload
lzrc open --key recipient.sk --in payload.lzrc --out payload.out --label "release-1.0" --payload
```

Generate a C++ byte array for a build-time protected string:

```sh
lzrc protect --key recipient.pk --text "https://license.example.internal" --label "endpoint" --cpp kEndpointBlob
```

Run a local session round-trip check:

```sh
lzrc session-demo --iterations 10
```

Issue and verify a device-bound, expiring license token and gate an encrypted asset vault on it:

```sh
lzrc license-issue --key recipient.pk --product vision-sdk --customer acme --device hw-id-01 --expires 1900000000 --features 0x05 --out acme.lic
lzrc license-verify --key recipient.sk --in acme.lic --product vision-sdk --device hw-id-01 --features 0x05
lzrc vault-pack --key recipient.pk --in model.onnx --name weights/model.onnx --out release.lzvault --label release-2026
lzrc vault-unpack --key recipient.sk --in release.lzvault --name weights/model.onnx --out recovered.onnx --license acme.lic --product vision-sdk --device hw-id-01 --label release-2026
```

Run an encrypted ML-KEM-1024 TCP server and client directly from the CLI:

```sh
lzrc serve --key server.sk --listen 127.0.0.1:9443
lzrc connect --key server.pk --host 127.0.0.1:9443 --message "service:heartbeat"
```

## Language bindings

All bindings wrap the C ABI declared in `include/lzrc/lzrc.h` and expose key generation, fingerprints, envelopes, chunked payloads, base64 helpers, and authenticated sessions.

### Rust

Location: `bindings/rust`

Build the native library first (or let `build.rs` invoke CMake automatically), then run:

```sh
cd bindings/rust
cargo test
```

Set `LZRC_LIBRARY_DIR` to override where `build.rs` searches for `lzrc_static` or `lzrc`. On Windows with a `windows-gnu` Rust toolchain, `build.rs` links dynamically against `lzrc.dll` so ensure `build/Release` is on `PATH`.

### Go

Location: `bindings/go`

Build the native library first, then run with cgo enabled:

```sh
cd bindings/go
go test -v ./...
```

On Linux and macOS, cgo links against `build/liblzrc_static.a`. On Windows, cgo requires a GCC/MinGW toolchain matching the built library.

### C# (.NET 8)

Location: `bindings/csharp`

Build the shared library (`lzrc.dll`, `liblzrc.so`, or `liblzrc.dylib`), point `LZRC_LIBRARY` to it, and run the test executable:

```sh
LZRC_LIBRARY=/path/to/liblzrc.so dotnet run --project bindings/csharp/tests/Lzrc.Tests.csproj
```

### Python

Location: `bindings/python`

Uses standard-library `ctypes` with no external dependencies. Point `LZRC_LIBRARY` to the shared library if it is not in the default `build/` location:

```sh
python3 -m unittest discover -s bindings/python -v
```

## Security model and limitations

ML-KEM-1024 protects confidentiality against adversaries who record ciphertext today and attempt decryption with a future quantum computer. It does not solve endpoint key custody on its own.

If a decapsulation key is embedded directly inside a distributed binary, an analyst with access to that binary can recover the key at runtime. For production software protection, keep decapsulation keys off-device (for example in a license server, HSM, or hardware-backed enclave) or provision short-lived per-device keys over an authenticated channel.

See `SECURITY.md` for vulnerability reporting instructions.

## License

MIT. See `LICENSE`. Third-party FIPS 203 ML-KEM reference sources in `third_party/mlkem/` retain their original public-domain / MIT notices in `third_party/mlkem/LICENSE`.
