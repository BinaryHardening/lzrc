# Contributing to LZRC-MLKEM

Thank you for your interest in contributing to LZRC-MLKEM.

## Development setup

1. Fork or branch from `main`.
2. Build the C++23 library and run the full CTest suite:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

3. Run tests for any language binding you modify (Rust, Go, C#, Python).

## Coding conventions

- C++23 is required (`CMAKE_CXX_STANDARD 23`).
- Prefer `using namespace std;` inside `namespace lzrc` and in `.cpp` files rather than repeating `std::`.
- Use `Result<T>` (`std::expected<T, Error>`) for fallible operations. Do not throw exceptions across the C ABI boundary (`src/capi.cpp`).
- Store secret material in `SecureVector` or fixed-size buffers that are explicitly zeroized on exit.
- Keep public C ABI signatures binary-compatible within a major version and document memory ownership in `include/lzrc/lzrc.h`.
- Add unit tests for every new feature, bug fix, or wire-format change.

## Pull requests

- Keep pull requests focused on a single topic.
- Complete the checklist in `.github/PULL_REQUEST_TEMPLATE.md`.
- Ensure all CI checks pass on Linux, Windows, and macOS before requesting review.

## Security issues

Do not open public issues or pull requests for security vulnerabilities. Follow the private disclosure process in `SECURITY.md`.
