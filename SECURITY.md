# Security Policy

## Supported versions

Only the latest release on the `main` branch receives security updates.

## Reporting a vulnerability

If you discover a cryptographic flaw, memory safety issue, side-channel leak, or authentication bypass in LZRC-MLKEM:

1. Do not open a public GitHub issue or pull request.
2. Report the finding privately using GitHub Security Advisories for this repository, or contact the BinaryHardening maintainers directly.
3. Include a clear description of the affected component, the security impact, and a minimal reproduction or test vector if available.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Scope notes

- Issues in the FIPS 203 ML-KEM-1024 implementation, HKDF/AEAD construction, session state machine, constant-time comparisons, zeroization, C ABI memory safety, and language bindings are in scope.
- Extraction of a secret key that a caller deliberately embedded in an unprotected client binary is outside the cryptographic boundary of the library; see the Security model section of `README.md`.
