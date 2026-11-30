# aegis-pack (AuthorizationManage)

Rust workspace for Windows x64 (`PE32+`) executable/DLL analysis, SDK-marked L3 bytecode virtualization, and commercial-grade Ed25519 software authorization/licensing.

## Workspace Layout

- `crates/aegis-common` — `#![no_std]` shared binary ABI, RFC 8439 ChaCha20, zero-alloc LZSS, FNV-1a/CRC32, and L3 VM ISA + interpreter
- `crates/aegis-pe` — x64 PE32+ parser, structural/compatibility inspector, selective `.rsrc` resource preservation, and DLL `.edata` export directory relocation
- `crates/aegis-sdk` — C/C++ headers (`include/aegis_sdk.h`, `include/aegis_license.h`) and Rust macros (`AEGIS_VM_START` / `AEGIS_VM_END`)
- `crates/aegis-vm` — Marker scanner, `iced-x86` x64-to-VM-IR lifter, and randomized-opcode encrypted bytecode compiler
- `crates/aegis-license` — Ed25519 vendor keygen/issuer, SHA-256 hardware fingerprint (HWID) binding, expiration & anti-clock-rollback checks, feature flags, revocation lists, and C/C++ FFI
- `crates/aegis-cli` — Unified CLI (`aegis-pack inspect`, `aegis-pack vm-compile`, `aegis-pack license ...`)
- `tests/fixtures` — Sample C fixtures for Windows x64 EXE and DLL verification

## Quick Start

```bash
# Run unit tests across all crates
cargo test --workspace

# 1) Generate Ed25519 vendor keys
cargo run -p aegis-cli -- license keygen --out-dir /tmp/keys

# 2) Compute local machine HWID
cargo run -p aegis-cli -- license hwid --verbose

# 3) Issue an HWID-bound signed license
cargo run -p aegis-cli -- license issue \
  --private-key /tmp/keys/vendor_private.key \
  --id 1001 \
  --product com.acme.app.x64 \
  --licensee "Alice <alice@acme.com>" \
  --days 365 \
  --seats 5 \
  --features 0x0F \
  --hwid <HWID_FROM_STEP_2> \
  --meta tier=enterprise \
  -o /tmp/client.lic

# 4) Verify the license
cargo run -p aegis-cli -- license verify \
  --public-key /tmp/keys/vendor_public.key \
  --product com.acme.app.x64 \
  --license /tmp/client.lic \
  --require-features 0x03

# 5) Inspect a Windows x64 EXE/DLL and compile VM-marked regions
cargo run -p aegis-cli -- inspect path/to/target.exe
cargo run -p aegis-cli -- vm-compile path/to/target.dll
```
