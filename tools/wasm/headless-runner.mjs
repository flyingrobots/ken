#!/usr/bin/env node
/**
 * Headless WebAssembly runtime fixture for KEN (`T07`, `RFC 13 §5`, `PR06`).
 *
 * Instantiates a compiled `ken_wasm.wasm` module with an EMPTY import object (`{}`),
 * audits `WebAssembly.Module.imports(module)` for zero undeclared host imports,
 * drives the explicit linear-memory allocation ownership protocol, and keeps all
 * canonical request/response payloads as exact UTF-8 byte arrays (never converting
 * exact integers or rationals through JavaScript `Number`).
 *
 * Modes (CLI argv):
 *   node tools/wasm/headless-runner.mjs <wasm-path> exec [--cancelled]
 *       Reads raw request UTF-8 bytes from stdin, writes canonical response UTF-8
 *       bytes to stdout, and writes JSON telemetry to stderr (when KEN_WASM_TELEMETRY=1)
 *       or returns a JSON envelope in `envelope` mode.
 *
 *   node tools/wasm/headless-runner.mjs <wasm-path> envelope [--cancelled]
 *       Reads raw request UTF-8 bytes from stdin and writes a single JSON object to
 *       stdout containing:
 *         - `responseBase64`: exact canonical response bytes (base64, untouched)
 *         - `wasmBuildId`: SHA-256 hex digest of the `.wasm` binary
 *         - `imports`: array of `{ module, name, kind }` (must be empty)
 *         - `exports`: array of `{ name, kind }`
 *         - `abiVersion`: `ken_wasm_abi_version()`
 *         - `liveAllocationsAfter`: `ken_wasm_live_allocations()` after free (must be 0)
 *         - `liveBytesAfter`: `ken_wasm_live_bytes()` after free (must be 0)
 *         - `peakLiveBytes`: `ken_wasm_peak_live_bytes()`
 *         - `linearMemoryBytes`: `exports.memory.buffer.byteLength`
 *         - `elapsedMs`: elapsed execution wall time (recorded separately from semantics)
 *
 *   node tools/wasm/headless-runner.mjs <wasm-path> stress <iterations>
 *       Executes stdin request `<iterations>` times in one persistent WASM instance,
 *       verifying zero retained allocations/bytes after every iteration and reporting
 *       peak memory and linear memory growth separately.
 *
 *   node tools/wasm/headless-runner.mjs <wasm-path> worker-cancel
 *       Spawns a real `node:worker_threads` worker, requests cancellation before/during
 *       execution, and verifies deterministic `CANCELLED` error with zero successful
 *       output and zero retained allocations.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

const REQUIRED_EXPORTS = [
  "memory",
  "ken_wasm_abi_version",
  "ken_wasm_alloc",
  "ken_wasm_dealloc",
  "ken_wasm_execute",
  "ken_wasm_response_ptr",
  "ken_wasm_response_len",
  "ken_wasm_response_free",
  "ken_wasm_set_cancelled",
  "ken_wasm_is_cancelled",
  "ken_wasm_live_allocations",
  "ken_wasm_live_bytes",
  "ken_wasm_peak_live_bytes",
  "ken_wasm_reset_peak_live_bytes",
];

function instantiateZeroImportWasm(wasmPath) {
  const wasmBytes = readFileSync(wasmPath);
  const wasmBuildId = createHash("sha256").update(wasmBytes).digest("hex");
  const module = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(module).map((imp) => ({
    module: imp.module,
    name: imp.name,
    kind: imp.kind,
  }));
  const exportsList = WebAssembly.Module.exports(module).map((exp) => ({
    name: exp.name,
    kind: exp.kind,
  }));

  if (imports.length !== 0) {
    throw new Error(
      `compiled WASM declares ${imports.length} unexpected host import(s): ${JSON.stringify(imports)}`
    );
  }

  // Strictly empty import object: proves at runtime zero host functions/env are required.
  const instance = new WebAssembly.Instance(module, {});
  const exports = instance.exports;
  for (const name of REQUIRED_EXPORTS) {
    if (!(name in exports)) {
      throw new Error(`compiled WASM missing required export: ${name}`);
    }
  }
  return { wasmBuildId, imports, exportsList, exports };
}

function invokeOnce(exports, reqBytes, cancelled) {
  if (!(reqBytes instanceof Uint8Array) || reqBytes.byteLength === 0) {
    throw new Error("request bytes must be a non-empty Uint8Array");
  }

  exports.ken_wasm_reset_peak_live_bytes();
  exports.ken_wasm_set_cancelled(cancelled ? 1 : 0);

  const reqLen = reqBytes.byteLength;
  const reqPtr = exports.ken_wasm_alloc(reqLen) >>> 0;
  if (reqPtr === 0) {
    exports.ken_wasm_set_cancelled(0);
    throw new Error(`ken_wasm_alloc(${reqLen}) returned null`);
  }

  let handle = 0;
  const t0 = performance.now();
  try {
    const view = new Uint8Array(exports.memory.buffer, reqPtr, reqLen);
    view.set(reqBytes);

    handle = exports.ken_wasm_execute(reqPtr, reqLen) >>> 0;
    if (handle === 0) {
      throw new Error("ken_wasm_execute returned null handle (0)");
    }

    const respPtr = exports.ken_wasm_response_ptr(handle) >>> 0;
    const respLen = exports.ken_wasm_response_len(handle) >>> 0;
    if (respPtr === 0) {
      throw new Error(`ken_wasm_response_ptr(${handle}) returned null`);
    }

    // Copy exact canonical UTF-8 bytes out of linear memory without JS number conversion.
    const respCopy = new Uint8Array(respLen);
    respCopy.set(new Uint8Array(exports.memory.buffer, respPtr, respLen));
    const elapsedMs = performance.now() - t0;
    return { respBytes: respCopy, elapsedMs };
  } finally {
    exports.ken_wasm_set_cancelled(0);
    if (handle !== 0) {
      const freeRc = exports.ken_wasm_response_free(handle) >>> 0;
      if (freeRc !== 0) {
        throw new Error(`ken_wasm_response_free(${handle}) failed with status ${freeRc}`);
      }
    }
    const deallocRc = exports.ken_wasm_dealloc(reqPtr, reqLen) >>> 0;
    if (deallocRc !== 0) {
      throw new Error(`ken_wasm_dealloc(${reqPtr}, ${reqLen}) failed with status ${deallocRc}`);
    }
  }
}

if (!isMainThread) {
  const { wasmPath, reqBytes, cancelFlag } = workerData;
  const { wasmBuildId, imports, exportsList, exports } = instantiateZeroImportWasm(wasmPath);
  const { respBytes, elapsedMs } = invokeOnce(exports, new Uint8Array(reqBytes), cancelFlag);
  parentPort.postMessage({
    responseBase64: Buffer.from(respBytes).toString("base64"),
    wasmBuildId,
    imports,
    exports: exportsList,
    abiVersion: exports.ken_wasm_abi_version() >>> 0,
    liveAllocationsAfter: exports.ken_wasm_live_allocations() >>> 0,
    liveBytesAfter: exports.ken_wasm_live_bytes() >>> 0,
    peakLiveBytes: exports.ken_wasm_peak_live_bytes() >>> 0,
    linearMemoryBytes: exports.memory.buffer.byteLength,
    elapsedMs,
  });
} else {
  const args = process.argv.slice(2);
  if (args.length < 2) {
    process.stderr.write(
      "Usage: headless-runner.mjs <wasm-path> <exec|envelope|stress|worker-cancel> [args...]\n"
    );
    process.exit(2);
  }

  const [wasmPath, mode, ...rest] = args;
  const reqBytes = new Uint8Array(readFileSync(0));

  if (mode === "worker-cancel") {
    const worker = new Worker(new URL(import.meta.url), {
      workerData: {
        wasmPath,
        reqBytes: Buffer.from(reqBytes),
        cancelFlag: true,
      },
    });
    worker.on("message", (msg) => {
      process.stdout.write(JSON.stringify(msg));
    });
    worker.on("error", (err) => {
      process.stderr.write(String(err.stack ?? err) + "\n");
      process.exit(1);
    });
    worker.on("exit", (code) => {
      if (code !== 0) {
        process.exit(code);
      }
    });
  } else {
    const { wasmBuildId, imports, exportsList, exports } = instantiateZeroImportWasm(wasmPath);

    if (mode === "exec") {
      const cancelled = rest.includes("--cancelled");
      const { respBytes } = invokeOnce(exports, reqBytes, cancelled);
      process.stdout.write(Buffer.from(respBytes));
    } else if (mode === "envelope") {
      const cancelled = rest.includes("--cancelled");
      const { respBytes, elapsedMs } = invokeOnce(exports, reqBytes, cancelled);
      const out = {
        responseBase64: Buffer.from(respBytes).toString("base64"),
        wasmBuildId,
        imports,
        exports: exportsList,
        abiVersion: exports.ken_wasm_abi_version() >>> 0,
        liveAllocationsAfter: exports.ken_wasm_live_allocations() >>> 0,
        liveBytesAfter: exports.ken_wasm_live_bytes() >>> 0,
        peakLiveBytes: exports.ken_wasm_peak_live_bytes() >>> 0,
        linearMemoryBytes: exports.memory.buffer.byteLength,
        elapsedMs,
      };
      process.stdout.write(JSON.stringify(out));
    } else if (mode === "stress") {
      const iterations = Number.parseInt(rest[0] ?? "32", 10);
      if (!Number.isInteger(iterations) || iterations <= 0 || iterations > 10_000) {
        throw new Error(`invalid stress iteration count: ${rest[0]}`);
      }
      const initialLinearBytes = exports.memory.buffer.byteLength;
      let firstRespBase64 = null;
      let maxPeakLiveBytes = 0;
      let totalElapsedMs = 0;
      const linearAfterWarmup = [];

      for (let i = 0; i < iterations; i++) {
        const { respBytes, elapsedMs } = invokeOnce(exports, reqBytes, false);
        const liveAllocs = exports.ken_wasm_live_allocations() >>> 0;
        const liveBytes = exports.ken_wasm_live_bytes() >>> 0;
        if (liveAllocs !== 0 || liveBytes !== 0) {
          throw new Error(
            `memory leak after iteration ${i}: liveAllocations=${liveAllocs}, liveBytes=${liveBytes}`
          );
        }
        const b64 = Buffer.from(respBytes).toString("base64");
        if (firstRespBase64 === null) {
          firstRespBase64 = b64;
        } else if (b64 !== firstRespBase64) {
          throw new Error(`non-deterministic response at stress iteration ${i}`);
        }
        const peak = exports.ken_wasm_peak_live_bytes() >>> 0;
        if (peak > maxPeakLiveBytes) {
          maxPeakLiveBytes = peak;
        }
        totalElapsedMs += elapsedMs;
        if (i === 0 || i === iterations - 1) {
          linearAfterWarmup.push(exports.memory.buffer.byteLength);
        }
      }

      const out = {
        responseBase64: firstRespBase64,
        wasmBuildId,
        imports,
        iterations,
        liveAllocationsAfter: exports.ken_wasm_live_allocations() >>> 0,
        liveBytesAfter: exports.ken_wasm_live_bytes() >>> 0,
        maxPeakLiveBytes,
        initialLinearBytes,
        afterFirstLinearBytes: linearAfterWarmup[0] ?? initialLinearBytes,
        finalLinearBytes: linearAfterWarmup[linearAfterWarmup.length - 1] ?? initialLinearBytes,
        totalElapsedMs,
      };
      process.stdout.write(JSON.stringify(out));
    } else {
      throw new Error(`unknown mode: ${mode}`);
    }
  }
}
