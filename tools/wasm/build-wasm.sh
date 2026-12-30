#!/usr/bin/env bash
set -euo pipefail

# Reproducible WebAssembly build and zero-host-import audit for KEN (`T07`, `PR06`).
# Requires the optional `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if command -v rustup >/dev/null 2>&1; then
  RUSTUP_CARGO="$(rustup which cargo 2>/dev/null || true)"
  if [[ -n "$RUSTUP_CARGO" ]]; then
    RUSTUP_BIN="$(dirname "$RUSTUP_CARGO")"
    export PATH="$RUSTUP_BIN:$PATH"
  fi
fi

SYSROOT="$(rustc --print sysroot)"
if [[ ! -d "$SYSROOT/lib/rustlib/wasm32-unknown-unknown/lib" ]]; then
  echo "error: optional wasm32-unknown-unknown target is not installed for $(rustc --version)" >&2
  echo "hint: run 'rustup target add wasm32-unknown-unknown'" >&2
  exit 1
fi

resolve_target_dir() {
  local metadata
  metadata="$(cargo metadata --format-version 1 --no-deps --locked --manifest-path "$REPO_ROOT/Cargo.toml")"
  if command -v node >/dev/null 2>&1; then
    node -e '
const fs = require("node:fs");
const meta = JSON.parse(fs.readFileSync(0, "utf8"));
if (!meta.target_directory || typeof meta.target_directory !== "string") {
  process.exit(1);
}
process.stdout.write(meta.target_directory);
' <<<"$metadata"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"], end="")' <<<"$metadata"
  else
    printf '%s' "${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
  fi
}

cargo build -p ken-wasm --target wasm32-unknown-unknown --release --locked

TARGET_DIR="$(resolve_target_dir)"
WASM_PATH="$TARGET_DIR/wasm32-unknown-unknown/release/ken_wasm.wasm"
if [[ ! -f "$WASM_PATH" ]]; then
  echo "error: expected compiled WASM artifact at $WASM_PATH" >&2
  exit 1
fi

if command -v node >/dev/null 2>&1; then
  node -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
const bytes = fs.readFileSync(process.argv[1]);
const mod = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(mod);
const exportsList = WebAssembly.Module.exports(mod);
const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
console.log(JSON.stringify({
  artifact: process.argv[1],
  byteLength: bytes.byteLength,
  sha256,
  imports,
  exportCount: exportsList.length
}, null, 2));
if (imports.length !== 0) {
  console.error("FAIL: unexpected host imports detected");
  process.exit(1);
}
' "$WASM_PATH"
else
  echo "built $WASM_PATH (install node to run JS import-inventory audit)"
fi
