# Changelog

## Unreleased

- Added hardened protected code image sealing (`seal_protected_code_image` / `open_protected_code_image` / `open_protected_code_image_executable`, `inspect_protected_code_image`) with ML-KEM-1024 recipient keys, engagement and environmental claim binding, authenticated time windows, optional single-use replay protection, 64 MiB size limits, and guarded read/execute image opening.
- Added `lzrc_seal_protected_code_image` / `lzrc_open_protected_code_image` to the C ABI.
- Added executable page protection (`PageAccess::read_execute`, `GuardedBuffer::protect_executable`) to `memguard.hpp`.
- Added `test_protected_code_image.cpp` and C ABI coverage for round trips, wrong keys, tampering, policy mismatch, time windows, claim mismatch, size limits, and single-use behavior.
- Renamed the chunked artifact API from `payload` to `binary envelope` (`binary_envelope.hpp`, `seal_binary_envelope` / `open_binary_envelope`, `lzrc_seal_binary_envelope` / `lzrc_open_binary_envelope`) and the executable artifact API from `shellcode` to `protected code image` (`protected_code_image.hpp`, `lzrc_seal_protected_code_image` / `lzrc_open_protected_code_image`). This is a breaking rename for the C ABI and language bindings.
- Added `--binary-envelope` as the CLI flag for chunked sealing.

## v1.0.0 - 2026-12-03

Release: https://github.com/BinaryHardening/lzrc/releases/tag/v1.0.0
Background research: https://github.com/x86byte/LZRC-MLKEM

- Initial C++23 implementation of FIPS 203 ML-KEM-1024 validated against NIST ACVP test vectors.
- Authenticated envelope encryption (`seal_envelope` / `open_envelope`) using HKDF-SHA-256 and ChaCha20-Poly1305.
- Build-time string protection (`protect_string` / `protect_string_as_cpp_source` / `ProtectedString`).
- Chunked authenticated binary envelope sealing (`seal_binary_envelope` / `open_binary_envelope`, streaming and file APIs).
- Mutually keyed post-quantum session protocol (`SessionFactory::initiate` / `accept`, `Session::finish` / `send` / `receive`) with monotonic replay protection.
- Flat C ABI (`include/lzrc/lzrc.h`) with explicit symbol visibility (`LZRC_API`).
- `lzrc` CLI tool (`keygen`, `fingerprint`, `seal`, `open`, `seal-text`, `open-text`, `protect`, `session-demo`).
- Language bindings and test suites for Rust, Go, C# (.NET 8), and Python (`ctypes`).
- Prebuilt `v1.0.0` packages (`lzrc-v1.0.0-linux-x86_64.tar.gz`, `lzrc-v1.0.0-windows-x64.zip`, `SHA256SUMS.txt`), GitHub Actions CI matrix (Ubuntu, Windows, macOS, and Ubuntu ASan/UBSan), and automated release workflow.
