# aegis-pack (AuthorizationManage)

Rust workspace for Windows x64 (`PE32+`) executable/DLL analysis, SDK-marked L3 bytecode virtualization (48-opcode x64 ISA + obfuscation + linkable runtime), and commercial-grade Ed25519 software authorization/licensing.

## Workspace Layout

- `crates/aegis-common` — `#![no_std]` shared binary ABI, RFC 8439 ChaCha20, zero-alloc LZSS, FNV-1a/CRC32, and 48-opcode x64 L3 VM ISA + interpreter
- `crates/aegis-pe` — x64 PE32+ deep analyzer (Imports, Exports, Relocations, `.pdata` Exceptions, TLS Callbacks, LoadConfig64, Delay Imports, Shannon entropy, compatibility findings & JSON report), selective `.rsrc` resource preservation, and DLL `.edata` export directory relocation
- `crates/aegis-sdk` — C/C++ headers (`include/aegis_sdk.h`, `include/aegis_license.h`, `include/aegis_vm_runtime.h`) and Rust macros (`AEGIS_VM_START` / `AEGIS_VM_END`)
- `crates/aegis-vm` — Marker scanner, `iced-x86` x64-to-VM-IR lifter (arithmetic, shifts/rotates, `cmovcc`, `setcc`, `movzx`/`movsx`, `neg`/`not`, `push`/`pop`, memory ops), constant-splitting + basic-block-shuffling obfuscator, and `.avm` bytecode compiler
- `crates/aegis-vm-runtime` — Explicitly linkable Rust & C/C++ FFI VM runtime (`rlib` / `cdylib` / `staticlib`, Windows x64 `aegis_vm_runtime.dll` compatible)
- `crates/aegis-license` — Ed25519 vendor keygen/issuer, SHA-256 hardware fingerprint (HWID) binding, expiration & anti-clock-rollback checks, feature flags, revocation lists, and C/C++ FFI
- `crates/aegis-cli` — Unified CLI (`aegis-pack inspect [--deep|--json]`, `aegis-pack vm-compile`, `aegis-pack vm-run`, `aegis-pack license ...`)
- `tests/fixtures` — Sample C fixtures for Windows x64 EXE and DLL verification

## Quick Start

```bash
# Run unit tests across all crates
cargo test --workspace

# 1) Deep-analyze a Windows x64 EXE/DLL (human-readable or JSON report)
cargo run -p aegis-cli -- inspect path/to/target.dll --deep
cargo run -p aegis-cli -- inspect path/to/target.dll --json -o report.json

# 2) Compile & obfuscate SDK-marked x64 code into a portable .avm package
cargo run -p aegis-cli -- vm-compile tests/fixtures/bin/sample_vm_algo.dll \
  --obfuscate -o /tmp/algo.avm --key-out /tmp/algo.key

# 3) Execute the obfuscated .avm package in aegis-vm-runtime (Win64 args: RCX, RDX, R8, R9)
cargo run -p aegis-cli -- vm-run /tmp/algo.avm \
  --key /tmp/algo.key --arg0 0x12345678 --arg1 16

# 4) Generate Ed25519 keys, inspect HWID, issue & verify licenses
cargo run -p aegis-cli -- license keygen --out-dir /tmp/keys
cargo run -p aegis-cli -- license hwid --verbose
```
