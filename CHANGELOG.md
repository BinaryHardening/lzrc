# Changelog

## Unreleased

- Added hardened shellcode protection (`seal_shellcode` / `open_shellcode` / `open_shellcode_image`, `shellcode_inspect`) with ML-KEM-1024 recipient keys, engagement and environmental claim binding, authenticated time windows, optional single-use replay protection, 64 MiB size limits, and guarded read/execute image opening.
- Added `lzrc_seal_shellcode` / `lzrc_open_shellcode` to the C ABI.
- Added executable page protection (`PageAccess::read_execute`, `GuardedBuffer::protect_executable`) to `memguard.hpp`.
- Added `test_shellcode.cpp` and C ABI coverage for round trips, wrong keys, tampering, policy mismatch, time windows, claim mismatch, size limits, and single-use behavior.

## v1.0.0 - 2026-12-03

Release: https://github.com/BinaryHardening/lzrc/releases/tag/v1.0.0
Background research: https://github.com/x86byte/LZRC-MLKEM

- Initial C++23 implementation of FIPS 203 ML-KEM-1024 validated against NIST ACVP test vectors.
- Authenticated envelope encryption (`seal_envelope` / `open_envelope`) using HKDF-SHA-256 and ChaCha20-Poly1305.
- Build-time string protection (`protect_string` / `protect_string_as_cpp_source` / `ProtectedString`).
- Chunked authenticated payload sealing (`seal_payload` / `open_payload`, streaming and file APIs).
- Mutually keyed post-quantum session protocol (`SessionFactory::initiate` / `accept`, `Session::finish` / `send` / `receive`) with monotonic replay protection.
- Flat C ABI (`include/lzrc/lzrc.h`) with explicit symbol visibility (`LZRC_API`).
- `lzrc` CLI tool (`keygen`, `fingerprint`, `seal`, `open`, `seal-text`, `open-text`, `protect`, `session-demo`).
- Language bindings and test suites for Rust, Go, C# (.NET 8), and Python (`ctypes`).
- Prebuilt `v1.0.0` packages (`lzrc-v1.0.0-linux-x86_64.tar.gz`, `lzrc-v1.0.0-windows-x64.zip`, `SHA256SUMS.txt`), GitHub Actions CI matrix (Ubuntu, Windows, macOS, and Ubuntu ASan/UBSan), and automated release workflow.
