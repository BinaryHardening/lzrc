# Changelog

## v1.0.0 - 2026-12-03

- Initial C++23 implementation of FIPS 203 ML-KEM-1024 validated against NIST ACVP vectors.
- Authenticated envelope encryption (`seal_envelope` / `open_envelope`) using HKDF-SHA-256 and ChaCha20-Poly1305.
- Build-time string protection (`protect_string` / `protect_string_as_cpp_source` / `ProtectedString`).
- Chunked authenticated payload sealing (`seal_payload` / `open_payload`, streaming and file APIs).
- Mutually keyed post-quantum session protocol (`SessionFactory::initiate` / `accept`, `Session::finish` / `send` / `receive`) with monotonic replay protection.
- Flat C ABI (`include/lzrc/lzrc.h`) with explicit symbol visibility (`LZRC_API`).
- `lzrc` CLI tool (`keygen`, `fingerprint`, `seal`, `open`, `seal-text`, `open-text`, `protect`, `session-demo`).
- Language bindings and test suites for Rust, Go, C# (.NET 8), and Python (`ctypes`).
- GitHub Actions CI matrix (Ubuntu, Windows, macOS, and Ubuntu ASan/UBSan) and cross-platform release packaging workflow.
