# aegis-pack

Rust workspace prototype for Windows PE32+ (`x64`) executable/DLL analysis, resource & export directory relocation, and SDK-marked L3 bytecode virtualization.

## Workspace Layout

- `crates/aegis-common` — `#![no_std]` shared binary ABI, RFC 8439 ChaCha20, zero-alloc LZSS, FNV-1a/CRC32, and L3 VM ISA + interpreter
- `crates/aegis-pe` — PE32+ parser (`PeArch` extensible for x86), structural/compatibility inspector, selective `.rsrc` resource preservation, and DLL `.edata` export directory relocation
- `crates/aegis-sdk` — C/C++ header (`include/aegis_sdk.h`) and Rust macros (`AEGIS_VM_START` / `AEGIS_VM_END`)
- `crates/aegis-vm` — Marker scanner, `iced-x86` x64-to-VM-IR lifter, and randomized-opcode encrypted bytecode compiler
- `crates/aegis-cli` — CLI (`aegis-pack inspect` and `aegis-pack vm-compile`)
- `tests/fixtures` — Sample C fixtures for Windows x64 EXE and DLL verification

## Quick Start

```bash
# Run unit tests across all crates
cargo test --workspace

# Inspect a Windows x64 EXE or DLL
cargo run -p aegis-cli -- inspect path/to/target.exe

# Scan and compile AEGIS_VM_START/END marked regions
cargo run -p aegis-cli -- vm-compile path/to/target.dll
```
