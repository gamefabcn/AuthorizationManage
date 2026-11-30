#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST="$ROOT/dist/win64"
mkdir -p "$DIST"

echo "[1/3] Building Windows x64 aegis_license.dll & aegis_vm_runtime.dll..."
cargo build --release -p aegis-license -p aegis-vm-runtime --target x86_64-pc-windows-gnu

cp "$ROOT/target/x86_64-pc-windows-gnu/release/aegis_license.dll" "$DIST/"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/aegis_vm_runtime.dll" "$DIST/"

echo "[2/3] Compiling win64_client.exe linked against both DLLs..."
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra \
  -I "$ROOT/crates/aegis-sdk/include" \
  "$ROOT/examples/win64-client/main.c" \
  "$DIST/aegis_license.dll" \
  "$DIST/aegis_vm_runtime.dll" \
  -o "$DIST/win64_client.exe"

echo "[3/3] Done! Windows x64 bundle ready in $DIST:"
ls -lh "$DIST"
