"use strict";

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
  "ken_wasm_reset_peak_live_bytes"
];

let cachedExports = null;
let cachedImportCount = 0;

function instantiateZeroImportWasm(moduleOrBytes) {
  if (typeof WebAssembly === "undefined") {
    throw new Error("WebAssembly is unavailable in worker context");
  }
  const mod =
    moduleOrBytes instanceof WebAssembly.Module
      ? moduleOrBytes
      : new WebAssembly.Module(moduleOrBytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(
      "compiled WASM module declared " + imports.length + " undeclared host import(s)"
    );
  }
  const instance = new WebAssembly.Instance(mod, {});
  const exports = instance.exports;
  for (let i = 0; i < REQUIRED_EXPORTS.length; i += 1) {
    const name = REQUIRED_EXPORTS[i];
    if (!(name in exports)) {
      throw new Error("compiled WASM missing required export: " + name);
    }
  }
  cachedImportCount = imports.length;
  cachedExports = exports;
  return exports;
}

function invokeWasmOnce(exports, reqBytes, cancelBeforeExec) {
  if (!(reqBytes instanceof Uint8Array) || reqBytes.byteLength === 0) {
    throw new Error("request bytes must be a non-empty Uint8Array");
  }
  exports.ken_wasm_reset_peak_live_bytes();
  exports.ken_wasm_set_cancelled(cancelBeforeExec ? 1 : 0);

  const reqLen = reqBytes.byteLength;
  const reqPtr = exports.ken_wasm_alloc(reqLen) >>> 0;
  if (reqPtr === 0) {
    exports.ken_wasm_set_cancelled(0);
    throw new Error("ken_wasm_alloc returned null for " + reqLen + " bytes");
  }

  let handle = 0;
  const t0 = performance.now();
  try {
    const reqView = new Uint8Array(exports.memory.buffer, reqPtr, reqLen);
    reqView.set(reqBytes);

    handle = exports.ken_wasm_execute(reqPtr, reqLen) >>> 0;
    if (handle === 0) {
      throw new Error("ken_wasm_execute returned null handle");
    }

    const respPtr = exports.ken_wasm_response_ptr(handle) >>> 0;
    const respLen = exports.ken_wasm_response_len(handle) >>> 0;
    if (respPtr === 0) {
      throw new Error("ken_wasm_response_ptr returned null");
    }

    const respCopy = new Uint8Array(respLen);
    respCopy.set(new Uint8Array(exports.memory.buffer, respPtr, respLen));
    const elapsedMs = performance.now() - t0;
    return { respBytes: respCopy, elapsedMs: elapsedMs };
  } finally {
    exports.ken_wasm_set_cancelled(0);
    if (handle !== 0) {
      const freeRc = exports.ken_wasm_response_free(handle) >>> 0;
      if (freeRc !== 0) {
        throw new Error("ken_wasm_response_free failed with status " + freeRc);
      }
    }
    const deallocRc = exports.ken_wasm_dealloc(reqPtr, reqLen) >>> 0;
    if (deallocRc !== 0) {
      throw new Error("ken_wasm_dealloc failed with status " + deallocRc);
    }
  }
}

self.onmessage = function onWorkerMessage(event) {
  const msg = event.data || {};
  const runId = msg.runId;
  try {
    const source = msg.wasmModule || new Uint8Array(msg.wasmBytes);
    const exports = cachedExports || instantiateZeroImportWasm(source);
    const reqBytes = new Uint8Array(msg.requestUtf8Bytes);
    const out = invokeWasmOnce(exports, reqBytes, Boolean(msg.cancelBeforeExec));
    const liveAllocationsAfter = exports.ken_wasm_live_allocations() >>> 0;
    const liveBytesAfter = exports.ken_wasm_live_bytes() >>> 0;
    const peakLiveBytes = exports.ken_wasm_peak_live_bytes() >>> 0;
    const linearMemoryBytes = exports.memory.buffer.byteLength;
    const abiVersion = exports.ken_wasm_abi_version() >>> 0;

    if (liveAllocationsAfter !== 0 || liveBytesAfter !== 0) {
      self.postMessage({
        runId: runId,
        kind: "unavailable",
        reason: "WASM linear-memory leak detected after execution"
      });
      return;
    }

    const decoder = new TextDecoder("utf-8", { fatal: true });
    const responseText = decoder.decode(out.respBytes);
    self.postMessage({
      runId: runId,
      kind: "completed",
      responseText: responseText,
      telemetry: {
        abiVersion: abiVersion,
        importCount: cachedImportCount,
        liveAllocationsAfter: liveAllocationsAfter,
        liveBytesAfter: liveBytesAfter,
        peakLiveBytes: peakLiveBytes,
        linearMemoryBytes: linearMemoryBytes,
        elapsedMs: out.elapsedMs
      }
    });
  } catch (err) {
    self.postMessage({
      runId: runId,
      kind: "unavailable",
      reason: err && err.message ? String(err.message) : String(err)
    });
  }
};
