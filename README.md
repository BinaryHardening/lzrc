![lzrc](assets/banner.svg)

# lzrc

`lzrc` is a zero-dependency C++23 post-quantum cryptography and software protection library built around FIPS 203 ML-KEM-1024, RFC 7748 X25519, HKDF-SHA-256, and RFC 8439 ChaCha20-Poly1305. It ships with a CLI tool, a stable C ABI, and bindings for Rust, Go, C#, and Python.

## Design principles

- **Zero external dependencies**: self-contained C11/C++23 implementation using OS CSPRNGs (`BCryptGenRandom` / `getrandom` / `/dev/urandom`).
- **Authenticated by default**: all symmetric encryption uses ChaCha20-Poly1305 with protocol headers, metadata, and caller AAD bound into the tag.
- **Defense in depth**: OS-locked and guard-paged memory, encrypted-at-rest RAM containers, PBKDF2-hardened keystores, hybrid classical+PQ KEM, and FIPS-style power-on self-tests.
- **Explicit error handling**: `std::expected` (`Result<T>`) in C++23 and structured `lzrc_error` codes in the C ABI.

## Modules

### Core cryptography

| Header | Purpose |
| --- | --- |
| `include/lzrc/mlkem1024.hpp` | FIPS 203 ML-KEM-1024 (1,568 B public key, 3,168 B secret key, 1,568 B ciphertext, 32 B shared secret), NIST ACVP validated. |
| `include/lzrc/hybrid.hpp` | Constant-time RFC 7748 X25519 + ML-KEM-1024 IND-CCA2 hybrid KEM and envelopes with low-order point rejection. |
| `include/lzrc/crypto.hpp` | SHA-256, HMAC-SHA-256, HKDF-SHA-256, OS CSPRNG, and RFC 8439 ChaCha20-Poly1305. |
| `include/lzrc/secure.hpp` | Compiler-resistant `secure_zero`, constant-time equality, `SecureArray`, and zeroizing `SecureVector`. |

### Memory, key custody, and self-verification

| Header | Purpose |
| --- | --- |
| `include/lzrc/memguard.hpp` | `GuardedBuffer` (OS guard pages, `VirtualLock`/`mlock`, `MADV_DONTDUMP`, page-protection toggling including `protect_executable`) and `SealedMemory` (encrypted-at-rest RAM with RAII `scoped_access` and key rotation). |
| `include/lzrc/keystore.hpp` | Authenticated password-hardened `.lzkey` keystore using PBKDF2-HMAC-SHA-256 + ChaCha20-Poly1305 with header/metadata AAD binding. |
| `include/lzrc/threshold.hpp` | Constant-time GF(256) Shamir K-of-N secret sharing with SHA-256 commitments and per-guardian ML-KEM-1024 share sealing. |
| `include/lzrc/selftest.hpp` | FIPS-style Power-On Self-Test (`run_self_test`) covering all primitives and NIST SP 800-90B CSPRNG health checks (`rng_health_check`). |

### Data and software protection

| Header | Purpose |
| --- | --- |
| `include/lzrc/envelope.hpp` | One-shot authenticated ML-KEM-1024 envelopes with optional associated data. |
| `include/lzrc/envkey.hpp` | Environmental keying (`env_seal` / `env_open`): binds ML-KEM-1024 decryption to secret target claims (domain, host, OS) and an authenticated time window for cryptographic scope enforcement. |
| `include/lzrc/engagement.hpp` | Authorized operations safety guard (`EngagementGuard`): enforces Rules-of-Engagement target allowlists/exclusions, time windows, and an authenticated PQ emergency kill-switch while logging every decision into an encrypted `AuditLedger`. |
| `include/lzrc/binary_envelope.hpp` | Multi-chunk authenticated sealing for large binaries and resources with per-chunk nonces and final-chunk binding. |
| `include/lzrc/protected_code_image.hpp` | Protected code image sealing (`seal_protected_code_image` / `open_protected_code_image`): ML-KEM-1024 key encapsulation, engagement and environmental claim binding, authenticated time windows, optional single-use replay protection, and guarded read/execute image opening (`open_protected_code_image_executable`). |
| `include/lzrc/strings.hpp` | Build-time string literal sealing and C++ source generation (`protect_string_as_cpp_source`). |
| `include/lzrc/license.hpp` | Encrypted, device-bound, expiring software license tokens with 64-bit feature bitmasks. |
| `include/lzrc/vault.hpp` | Multi-asset `.lzvault` container unsealing named assets directly into zeroizing RAM, with optional license gating. |
| `include/lzrc/group.hpp` | Multi-recipient broadcast encryption (encrypt once with random CEK, wrap for up to 1,024 ML-KEM-1024 recipients, full recipient table bound into AAD). |
| `include/lzrc/ledger.hpp` | Append-only, SHA-256 hash-chained, ML-KEM-1024 encrypted `AuditLedger` detecting deletion, reordering, tampering, and tail truncation. |

### Network and device protocols

| Header | Purpose |
| --- | --- |
| `include/lzrc/session.hpp` | Authenticated ML-KEM-1024 session protocol with directional traffic keys, sequence replay protection, and mid-session forward-secret rekeying (`rekey_initiate` / `rekey_accept`). |
| `include/lzrc/transport.hpp` | Cross-platform framed PQ TCP/pipe channel (`SecureChannel`, `TcpListener`, `ByteStream`) with DoS frame limits and Slowloris socket timeouts. |
| `include/lzrc/mesh.hpp` | KEMTLS-style mutual ML-KEM-1024 device mesh (`MutualChannel`, `DeviceRegistry`) with pinned fingerprint allowlists. |
| `include/lzrc/onion.hpp` | Post-quantum multi-hop onion routing (`onion_wrap` / `onion_peel`) with up to 8 nested ML-KEM-1024 + ChaCha20-Poly1305 layers so intermediate relays never see plaintext or downstream routes. |

### Tooling and verification

- **C ABI** (`include/lzrc/lzrc.h`): flat `extern "C"` interface for FFI consumers.
- **CLI** (`tools/main.cpp`): key generation, sealing/opening, C++ string protection, license issuance/verification, `.lzvault` packing, and encrypted TCP `serve`/`connect`.
- **Verification suite** (`tests/`): NIST ACVP ML-KEM vectors, Welch's t-test constant-time checks (`test_timing.cpp`), and adversarial protocol/memory/ledger/protected-code-image tests (`test_attacks.cpp`, `test_hardening.cpp`, `test_protected_code_image.cpp`).

## Background

The project name comes from a technical analysis of how the Lazarus Group used ML-KEM-1024 in Operation FlashHole to protect binary delivery against harvest-now-decrypt-later collection, published at [x86byte/LZRC-MLKEM](https://github.com/x86byte/LZRC-MLKEM). `lzrc` is a defensive engineering library built on proper key separation, AEAD authentication, and memory hygiene.

## Building and installing

Prebuilt release archives (`SHA256SUMS.txt` included) are published on [GitHub Releases](https://github.com/BinaryHardening/lzrc/releases).

Requirements: CMake 3.25+ and a C++23 compiler (MSVC 2022 17.8+, GCC 13+, or Clang 17+).

```sh
git clone https://github.com/BinaryHardening/lzrc.git
cd lzrc
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Install headers, libraries, CLI, and CMake targets (`find_package(lzrc-mlkem REQUIRED)`):

```sh
cmake --install build --config Release --prefix /path/to/install
```

Sanitizer build (Linux / macOS):

```sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DLZRC_ENABLE_SANITIZERS=ON
cmake --build build-san
ctest --test-dir build-san --output-on-failure
```

## CLI quick reference

```sh
# Key generation and chunked binary sealing
lzrc keygen --public recipient.pk --secret recipient.sk
lzrc seal --key recipient.pk --in artifact.bin --out artifact.lzrc --label "release-1.0" --binary-envelope
lzrc open --key recipient.sk --in artifact.lzrc --out artifact.out --label "release-1.0" --binary-envelope

# Build-time protected string C++ array
lzrc protect --key recipient.pk --text "https://license.example.internal" --label "endpoint" --cpp kEndpointBlob

# Device-bound license + encrypted asset vault
lzrc license-issue --key recipient.pk --product vision-sdk --customer acme --device hw-id-01 --expires 1900000000 --features 0x05 --out acme.lic
lzrc vault-pack --key recipient.pk --in model.onnx --name weights/model.onnx --out release.lzvault --label release-2026
lzrc vault-unpack --key recipient.sk --in release.lzvault --name weights/model.onnx --out recovered.onnx --license acme.lic --product vision-sdk --device hw-id-01 --label release-2026

# Encrypted ML-KEM-1024 TCP channel
lzrc serve --key server.sk --listen 127.0.0.1:9443
lzrc connect --key server.pk --host 127.0.0.1:9443 --message "service:heartbeat"
```

## Language bindings

All bindings wrap `include/lzrc/lzrc.h`:

| Language | Location | Test command |
| --- | --- | --- |
| Rust | `bindings/rust` | `cd bindings/rust && cargo test` (`LZRC_LIBRARY_DIR` overrides search path; on Windows GNU toolchains add `build/Release` to `PATH`) |
| Go | `bindings/go` | `cd bindings/go && go test -v ./...` (links `build/liblzrc_static.a` via cgo) |
| C# (.NET 8) | `bindings/csharp` | `LZRC_LIBRARY=/path/to/liblzrc.so dotnet run --project bindings/csharp/tests/Lzrc.Tests.csproj` |
| Python | `bindings/python` | `python3 -m unittest discover -s bindings/python -v` (zero-dependency `ctypes`, optional `LZRC_LIBRARY`) |

## Security model and limitations

ML-KEM-1024 protects confidentiality against harvest-now-decrypt-later adversaries. It does not replace endpoint key custody: if a decapsulation key is embedded directly inside a distributed binary, an analyst with access to that binary can recover it at runtime. For production deployments, protect keys at rest with `.lzkey` keystores, guard active secrets with `GuardedBuffer` / `SealedMemory`, keep master keys in an HSM or threshold quorum (`threshold.hpp`), or provision short-lived per-device keys over an authenticated channel.

See `SECURITY.md` for vulnerability reporting instructions.

## License

MIT. See `LICENSE`. Third-party FIPS 203 ML-KEM reference sources in `third_party/mlkem/` retain their original public-domain / MIT notices in `third_party/mlkem/LICENSE`.
