# aegis-pack (AuthorizationManage)

Rust workspace for Windows x64 (`PE32+`) executable/DLL analysis, SDK-marked L3 bytecode virtualization (48-opcode x64 ISA + obfuscation + linkable runtime), and commercial-grade Ed25519 software authorization/licensing (offline Signed CRL + online Axum/SQLite activation server).

## Workspace Layout

- `crates/aegis-common` — `#![no_std]` shared binary ABI, RFC 8439 ChaCha20, zero-alloc LZSS, FNV-1a/CRC32, and 48-opcode x64 L3 VM ISA + interpreter
- `crates/aegis-pe` — x64 PE32+ deep analyzer (Imports, Exports, Relocations, `.pdata` Exceptions, TLS Callbacks, LoadConfig64, Delay Imports, Shannon entropy, compatibility findings & JSON report), selective `.rsrc` resource preservation, and DLL `.edata` export directory relocation
- `crates/aegis-sdk` — C/C++ headers (`include/aegis_sdk.h`, `include/aegis_license.h`, `include/aegis_vm_runtime.h`) and Rust macros (`AEGIS_VM_START` / `AEGIS_VM_END`)
- `crates/aegis-vm` — Marker scanner, `iced-x86` x64-to-VM-IR lifter, constant-splitting + basic-block-shuffling obfuscator, and `.avm` bytecode compiler
- `crates/aegis-vm-runtime` — Explicitly linkable Rust & C/C++ FFI VM runtime (`rlib` / `cdylib` / `staticlib`, Windows x64 `aegis_vm_runtime.dll` compatible)
- `crates/aegis-license` — Ed25519 vendor keygen/issuer, SHA-256 hardware fingerprint (HWID) binding, expiration & anti-clock-rollback checks, feature flags, **Signed CRL** (`ACR1`), and C/C++ FFI (`aegis_license.dll`)
- `crates/aegis-server` — Online Authorization & Licensing Server (`axum` + `tokio` + bundled `SQLite`) with embedded single-binary **Web Admin Console** (`GET /`), Admin REST API, Client activation/heartbeat/deactivation API, and `GET /api/v1/crl` Signed CRL endpoint
- `crates/aegis-cli` — Unified CLI (`aegis-pack inspect [--deep|--json]`, `aegis-pack vm-compile`, `aegis-pack vm-run`, `aegis-pack license ...`)
- `tests/fixtures` — Sample C fixtures for Windows x64 EXE and DLL verification

## Quick Start

```bash
# Run all unit & HTTP integration tests
cargo test --workspace

# 1) Launch the online Authorization Server (Axum + SQLite)
AEGIS_ADMIN_TOKEN=change-me cargo run -p aegis-server -- --bind 127.0.0.1:8080 --db ./aegis_auth.db

# 2) Deep-analyze a Windows x64 EXE/DLL (human-readable or JSON report)
cargo run -p aegis-cli -- inspect path/to/target.dll --deep
cargo run -p aegis-cli -- inspect path/to/target.dll --json -o report.json

# 3) Compile & obfuscate SDK-marked x64 code into a portable .avm package and execute
cargo run -p aegis-cli -- vm-compile tests/fixtures/bin/sample_vm_algo.dll \
  --obfuscate -o /tmp/algo.avm --key-out /tmp/algo.key
cargo run -p aegis-cli -- vm-run /tmp/algo.avm \
  --key /tmp/algo.key --arg0 0x12345678 --arg1 16

# 4) Offline Ed25519 keygen, license issuance, Signed CRL, and verification
cargo run -p aegis-cli -- license keygen --out-dir /tmp/keys
cargo run -p aegis-cli -- license issue-crl --private-key /tmp/keys/vendor_private.key --sequence 1 --revoked 1002 -o /tmp/revoked.crl
cargo run -p aegis-cli -- license verify --public-key /tmp/keys/vendor_public.key --product com.acme.app --license /tmp/client.lic --crl /tmp/revoked.crl
```

## Server REST API Summary (`aegis-server`)

- `GET /health` — Server time, vendor Ed25519 public key, and current CRL sequence
- `GET /api/v1/crl` — Freshly Ed25519-signed armored CRL for offline clients
- `POST /api/v1/client/activate` — Verify license & bind machine HWID seat (enforces `max_seats`)
- `POST /api/v1/client/heartbeat` — Refresh seat heartbeat & verify license is neither revoked nor expired
- `POST /api/v1/client/deactivate` — Release seat for machine migration
- `POST /api/v1/admin/licenses` (`Bearer` auth) — Issue & persist a signed license
- `GET /api/v1/admin/licenses` / `GET /api/v1/admin/licenses/:id` (`Bearer` auth) — List & inspect licenses, active seats, and audit logs
- `POST /api/v1/admin/licenses/:id/revoke` (`Bearer` auth) — Revoke license & bump CRL sequence
- `DELETE /api/v1/admin/licenses/:id/activations/:hwid` (`Bearer` auth) — Admin unbind device seat

## Docker One-Command Deployment

```bash
cp .env.example .env
# Edit .env and set a strong AEGIS_ADMIN_TOKEN
docker compose up -d --build
# Open http://<server-ip>:8080/ for the Web Admin Console
```

## Windows x64 C/C++ Integration Bundle

```bash
# Cross-compile aegis_license.dll, aegis_vm_runtime.dll, and win64_client.exe into dist/win64/
bash examples/win64-client/build_win64.sh
```
