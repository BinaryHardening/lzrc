## Summary

Describe the change and the problem it solves.

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Cryptographic or wire-format change
- [ ] Language binding update (Rust / Go / C# / Python)
- [ ] Documentation or CI update

## Checklist

- [ ] Built and passed `ctest --output-on-failure`
- [ ] Tested affected language bindings (Rust, Go, C#, Python)
- [ ] Added or updated unit tests covering the change
- [ ] Verified secret buffers are zeroized and no exceptions cross `src/capi.cpp`
- [ ] Updated `README.md` or header documentation where applicable
