# `ken-wasm` — Optional WebAssembly Reference Execution Target (`T07`, `RFC 13 §5`, `PR06`)

`ken-wasm` exposes the native KEN execution pipeline (numeric profiles, bounded `.ken` v2 carrier decoding, F08 admission, Parley-vous in-memory history resolution, query execution, and private `ken.branch-receipt/v1` attribution) over a bounded byte-in / canonical-JCS-byte-out WebAssembly C-ABI with zero undeclared host imports.

## Optional development dependency

The `wasm32-unknown-unknown` target is an **optional development dependency**. Default workspace builds, CLI commands, and native tests run unchanged without it.

Install the target and Node.js (for the headless WASM runtime fixture) when building or verifying the `.wasm` artifact locally:

```bash
rustup target add wasm32-unknown-unknown
```

## Reproducible build and import audit

Use the workspace Cargo aliases (`.cargo/config.toml`) or the build script:

```bash
cargo check-wasm
cargo build-wasm
./tools/wasm/build-wasm.sh
```

`tools/wasm/build-wasm.sh` compiles `target/wasm32-unknown-unknown/release/ken_wasm.wasm`, prints its SHA-256 build ID and byte length, and fails closed if `WebAssembly.Module.imports(...)` is non-empty.

## Running the `T07` contract suite

```bash
# Default run (executes native + C-ABI ownership + headless WASM parity when target and node are installed)
cargo test -p ken-wasm --test ken_t07_contract

# Strict run requiring the compiled wasm32-unknown-unknown binary + headless Node runtime
KEN_REQUIRE_WASM_RUNTIME=1 cargo test -p ken-wasm --test ken_t07_contract
```

## Explicit allocation ownership protocol

1. Host allocates input linear memory with `ken_wasm_alloc(byte_len) -> ptr`.
2. Host writes UTF-8 `ken.wasm-request/v1` bytes into `[ptr .. ptr + byte_len]`.
3. Host calls `ken_wasm_execute(ptr, byte_len) -> handle`.
4. Host reads canonical RFC 8785 JCS `ken.wasm-response/v1` bytes from `ken_wasm_response_ptr(handle)` / `ken_wasm_response_len(handle)`.
5. Host releases both buffers via `ken_wasm_response_free(handle)` and `ken_wasm_dealloc(ptr, byte_len)`.
6. Host verifies `ken_wasm_live_allocations() == 0` and `ken_wasm_live_bytes() == 0`.
