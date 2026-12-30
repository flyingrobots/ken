#!/usr/bin/env node
/**
 * Cold-profile offline browser differential exam harness for KEN (`T12`, `RFC 13 §5`, `PR06`).
 *
 * Drives a real local headless Chrome/Chromium binary in a brand-new temporary
 * `--user-data-dir` profile with network strictly disabled, capturing:
 *   - Exact Chrome browser version (`Browser.getVersion`) and Node/WASM runner version
 *   - Full `EvaluateReaderOperationResult` semantic outputs & exported carrier bytes
 *   - Separate non-semantic worker telemetry (peak memory, linear memory, elapsed ms)
 *   - Zero external network requests and zero CSP violations (page + auto-attached Workers)
 *
 * Modes:
 *   node tools/wasm/offline-browser-exam.mjs replay-and-export <html-path>
 *   node tools/wasm/offline-browser-exam.mjs direct-wasm-probe <wasm-path> [--cancelled]
 *       (reads raw `ken.wasm-request/v1` UTF-8 bytes from stdin)
 *   node tools/wasm/offline-browser-exam.mjs cold-vs-warm <html-path> <warm-repeats>
 */

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const REQUIRED_WASM_EXPORTS = [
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

function findChromeBinary() {
  const explicit =
    typeof process.env.KEN_CHROME_BIN === "string"
      ? process.env.KEN_CHROME_BIN.trim()
      : "";
  if (explicit.length > 0) {
    if (existsSync(explicit) && statSync(explicit).isFile()) {
      return explicit;
    }
    throw new Error(
      `KEN_CHROME_BIN is set to a nonexistent or non-file path: ${explicit}`
    );
  }
  const candidates = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      return p;
    }
  }
  throw new Error(
    "no local Chrome/Chromium binary found (set KEN_CHROME_BIN to override)"
  );
}

function isAllowedOfflineUrl(url, expectedFileUrl) {
  if (typeof url !== "string") return false;
  return (
    (typeof expectedFileUrl === "string" &&
      expectedFileUrl.length > 0 &&
      url === expectedFileUrl) ||
    url === "about:blank" ||
    url.startsWith("blob:null/") ||
    url.startsWith("blob:file://")
  );
}

async function waitForDevToolsWs(chromeProc, timeoutMs) {
  return new Promise((resolvePromise, rejectPromise) => {
    let stderrBuf = "";
    let settled = false;

    const cleanupListeners = () => {
      clearTimeout(timer);
      if (chromeProc.stderr) {
        chromeProc.stderr.off("data", onStderrData);
      }
      chromeProc.off("exit", onExit);
      chromeProc.off("error", onError);
    };

    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      fn(value);
    };

    const timer = setTimeout(() => {
      settle(
        rejectPromise,
        new Error(`timed out waiting for Chrome DevTools endpoint:\n${stderrBuf}`)
      );
    }, timeoutMs);

    const onStderrData = (chunk) => {
      stderrBuf += chunk.toString();
      const match = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        settle(resolvePromise, match[1]);
        if (chromeProc.stderr) {
          chromeProc.stderr.resume();
        }
      }
    };

    const onExit = (code, signal) => {
      settle(
        rejectPromise,
        new Error(
          `Chrome exited early with code ${code}${signal ? ` (signal ${signal})` : ""}:\n${stderrBuf}`
        )
      );
    };

    const onError = (err) => {
      settle(
        rejectPromise,
        new Error(
          `failed to spawn Chrome: ${err && err.message ? err.message : String(err)}${stderrBuf ? `\n${stderrBuf}` : ""}`
        )
      );
    };

    if (chromeProc.stderr) {
      chromeProc.stderr.on("data", onStderrData);
    }
    chromeProc.on("exit", onExit);
    chromeProc.on("error", onError);
  });
}

class CdpSession {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = [];
    this.ws.onmessage = (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.reject(new Error(`CDP ${entry.method}: ${JSON.stringify(msg.error)}`));
        } else {
          entry.resolve(msg.result);
        }
      } else {
        if (
          msg.method === "Target.detachedFromTarget" &&
          msg.params &&
          msg.params.sessionId
        ) {
          this.rejectSessionPending(
            msg.params.sessionId,
            `CDP target session detached: ${msg.params.sessionId}`
          );
        }
        for (const fn of this.listeners) {
          fn(msg);
        }
      }
    };
    this.ws.onclose = () => this.rejectAllPending("CDP WebSocket closed");
    this.ws.onerror = () => this.rejectAllPending("CDP WebSocket error");
  }

  rejectSessionPending(sessionId, reason) {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.sessionId === sessionId) {
        this.pending.delete(id);
        clearTimeout(entry.timer);
        entry.reject(new Error(`${entry.method}: ${reason}`));
      }
    }
  }

  rejectAllPending(reason) {
    for (const [id, entry] of this.pending.entries()) {
      this.pending.delete(id);
      clearTimeout(entry.timer);
      entry.reject(new Error(`${entry.method}: ${reason}`));
    }
  }

  onEvent(fn) {
    this.listeners.push(fn);
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 20000) {
    if (this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(
        new Error(
          `CDP ${method}: WebSocket is not open (readyState=${this.ws.readyState})`
        )
      );
    }
    return new Promise((resolvePromise, rejectPromise) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          rejectPromise(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);
      this.pending.set(id, {
        resolve: resolvePromise,
        reject: rejectPromise,
        method,
        sessionId,
        timer,
      });
      const payload = { id, method, params };
      if (sessionId) {
        payload.sessionId = sessionId;
      }
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        rejectPromise(
          new Error(
            `CDP ${method}: WebSocket send failed: ${err && err.message ? err.message : String(err)}`
          )
        );
      }
    });
  }

  async evalJson(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        `page eval exception: ${JSON.stringify(res.exceptionDetails)}`
      );
    }
    return res.result ? res.result.value : undefined;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function openColdOfflineBrowser(chromeBin, htmlPath) {
  const profileDir = mkdtempSync(join(tmpdir(), "ken-t12-chrome-profile-"));
  const chromeArgs = [
    "--headless=new",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--metrics-recording-only",
    "--host-resolver-rules=MAP * ~NOTFOUND",
    `--user-data-dir=${profileDir}`,
    "--remote-debugging-port=0",
    "about:blank",
  ];

  const chrome = spawn(chromeBin, chromeArgs, {
    stdio: ["ignore", "pipe", "pipe"],
  });

  const cleanup = () => {
    try {
      chrome.kill("SIGKILL");
    } catch {
      // ignore
    }
    try {
      rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  };

  try {
    const browserWsUrl = await waitForDevToolsWs(chrome, 15000);
    const httpBase = browserWsUrl
      .replace(/^ws:/, "http:")
      .replace(/\/devtools\/browser\/.*$/, "");
    const versionResp = await fetch(`${httpBase}/json/version`, {
      signal: AbortSignal.timeout(10000),
    });
    if (!versionResp.ok) {
      throw new Error(
        `Chrome DevTools /json/version returned HTTP ${versionResp.status} ${versionResp.statusText}`
      );
    }
    const versionInfo = await versionResp.json();
    const targetsResp = await fetch(`${httpBase}/json/list`, {
      signal: AbortSignal.timeout(10000),
    });
    if (!targetsResp.ok) {
      throw new Error(
        `Chrome DevTools /json/list returned HTTP ${targetsResp.status} ${targetsResp.statusText}`
      );
    }
    const targets = await targetsResp.json();
    const pageTarget = targets.find((t) => t.type === "page");
    if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
      throw new Error("no page target found in Chrome DevTools");
    }

    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      const wsOpenTimeoutMs = 15000;
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          ws.onopen = null;
          ws.onerror = null;
          ws.onclose = null;
          try {
            ws.close();
          } catch {
            // ignore
          }
          rej(
            new Error(
              `timed out after ${wsOpenTimeoutMs}ms waiting for Chrome DevTools WebSocket to open`
            )
          );
        }
      }, wsOpenTimeoutMs);
      ws.onopen = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          res();
        }
      };
      ws.onerror = (e) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          rej(
            new Error(
              `Chrome DevTools WebSocket error during connect: ${e && e.message ? e.message : String(e)}`
            )
          );
        }
      };
      ws.onclose = (ev) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          rej(
            new Error(
              `Chrome DevTools WebSocket closed before open (code=${ev && ev.code !== undefined ? ev.code : "unknown"})`
            )
          );
        }
      };
    });
    const cdp = new CdpSession(ws);

    const networkRequests = [];
    const cdpCspLogs = [];
    const consoleErrors = [];
    const workerMonitorErrors = [];
    const detachedSessions = new Set();
    const pendingWorkerSetups = new Set();

    const isDetachedSessionError = (sid, err) => {
      if (detachedSessions.has(sid)) return true;
      const text = String(err && err.message ? err.message : err);
      return (
        text.includes("Session with given id not found") ||
        text.includes("Target closed") ||
        text.includes("Inspected target navigated or closed")
      );
    };

    cdp.onEvent((msg) => {
      if (msg.method === "Target.detachedFromTarget") {
        if (msg.params && msg.params.sessionId) {
          detachedSessions.add(msg.params.sessionId);
        }
      } else if (msg.method === "Target.attachedToTarget") {
        const sid = msg.params.sessionId;
        const targetInfo = (msg.params && msg.params.targetInfo) || {};
        const targetType = targetInfo.type || "";
        const setupPromise = (async () => {
          try {
            await cdp.send("Network.enable", {}, sid);
            if (targetType !== "worker") {
              await cdp.send(
                "Network.emulateNetworkConditions",
                {
                  offline: true,
                  latency: 0,
                  downloadThroughput: 0,
                  uploadThroughput: 0,
                },
                sid
              );
            }
          } catch (err) {
            if (!isDetachedSessionError(sid, err)) {
              workerMonitorErrors.push({
                sessionId: sid,
                targetType,
                error: String(err && err.message ? err.message : err),
              });
            }
          } finally {
            await cdp
              .send("Runtime.runIfWaitingForDebugger", {}, sid)
              .catch((err) => {
                if (!isDetachedSessionError(sid, err)) {
                  workerMonitorErrors.push({
                    sessionId: sid,
                    targetType,
                    error: `Runtime.runIfWaitingForDebugger: ${String(err && err.message ? err.message : err)}`,
                  });
                }
              });
          }
        })();
        pendingWorkerSetups.add(setupPromise);
        setupPromise.finally(() => pendingWorkerSetups.delete(setupPromise));
      } else if (msg.method === "Network.requestWillBeSent") {
        const req = msg.params.request || {};
        networkRequests.push({
          url: req.url || "",
          method: req.method || "",
          type: msg.params.type || "",
          sessionId: msg.sessionId || "page",
        });
      } else if (msg.method === "Log.entryAdded") {
        const entry = msg.params.entry || {};
        const text = String(entry.text || "");
        if (
          text.includes("Content Security Policy") ||
          text.includes("wasm-unsafe-eval") ||
          entry.source === "security"
        ) {
          cdpCspLogs.push({ source: entry.source || "", text });
        }
        if (entry.level === "error") {
          consoleErrors.push(text);
        }
      } else if (msg.method === "Runtime.consoleAPICalled") {
        if (msg.params.type === "error") {
          const text = (msg.params.args || [])
            .map((a) => a.value ?? a.description ?? "")
            .join(" ");
          consoleErrors.push(text);
        }
      } else if (msg.method === "Runtime.exceptionThrown") {
        consoleErrors.push(
          JSON.stringify(msg.params.exceptionDetails || "exception")
        );
      }
    });

    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });
    await cdp.send("Network.emulateNetworkConditions", {
      offline: true,
      latency: 0,
      downloadThroughput: 0,
      uploadThroughput: 0,
    });

    const fileUrl = pathToFileURL(resolve(htmlPath)).href;
    await cdp.send("Page.navigate", { url: fileUrl });

    return {
      cdp,
      fileUrl,
      browserVersion: String(versionInfo.Browser || versionInfo.product || "unknown-chrome"),
      userAgent: String(versionInfo["User-Agent"] || ""),
      v8Version: String(versionInfo["V8-Version"] || ""),
      nodeVersion: `node ${process.version}`,
      networkRequests,
      cdpCspLogs,
      consoleErrors,
      workerMonitorErrors,
      async waitForPendingWorkerSetups() {
        while (pendingWorkerSetups.size > 0) {
          await Promise.all(Array.from(pendingWorkerSetups));
        }
      },
      cleanup,
    };
  } catch (err) {
    cleanup();
    throw err;
  }
}

async function waitForCondition(cdp, jsPredicate, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await cdp.evalJson(jsPredicate);
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  const diag = await cdp
    .evalJson(
      `({ status: document.documentElement.getAttribute("data-ken-status"), err: window.__kenReader?.lastError ?? window.__kenProbeError ?? null })`
    )
    .catch(() => null);
  throw new Error(
    `timed out waiting for browser condition (${jsPredicate}); state=${JSON.stringify(diag)}`
  );
}

async function snapshotReaderResult(cdp) {
  return cdp.evalJson(`(() => {
    const reader = window.__kenReader || null;
    const res = reader && reader.lastResult ? reader.lastResult : null;
    const payloadEl = document.getElementById("ken-investigation-payload");
    const exportedCarrierBase64 = payloadEl
      ? payloadEl.textContent.replace(/[\\t\\n\\f\\r ]+/g, "")
      : "";
    const wasmMeta = document.querySelector('meta[name="ken-wasm-sha256"]');
    const shellMeta = document.querySelector('meta[name="ken-shell-version"]');
    return {
      status: reader ? reader.status : "unknown",
      documentTitle: document.title || "",
      lastError: reader ? reader.lastError : null,
      result: res,
      exportedCarrierBase64,
      wasmBuildSha256: wasmMeta ? wasmMeta.getAttribute("content") : null,
      shellVersion: shellMeta ? shellMeta.getAttribute("content") : null,
      readerCspViolations: reader ? reader.cspViolations : [],
      stateHistory: reader ? reader.stateHistory : [],
      workerTelemetry: reader ? reader.lastTelemetry : null,
    };
  })()`);
}

async function runReplayAndExport(htmlPath, chromeBin) {
  const session = await openColdOfflineBrowser(chromeBin, htmlPath);
  try {
    await waitForCondition(
      session.cdp,
      `window.__kenReader && ["verified","hypothetical","replayed","mismatch","unavailable","rejected","requires-evidence"].includes(window.__kenReader.status)`
    );
    await session.waitForPendingWorkerSetups();
    const snap = await snapshotReaderResult(session.cdp);
    const externalNetworkRequests = session.networkRequests.filter(
      (r) => !isAllowedOfflineUrl(r.url, session.fileUrl)
    );
    const cspViolations = [...snap.readerCspViolations, ...session.cdpCspLogs];
    if (session.workerMonitorErrors.length > 0) {
      throw new Error(
        `worker monitor errors: ${JSON.stringify(session.workerMonitorErrors)}`
      );
    }
    return {
      mode: "replay-and-export",
      browserVersion: session.browserVersion,
      v8Version: session.v8Version,
      nodeVersion: session.nodeVersion,
      status: snap.status,
      documentTitle: snap.documentTitle,
      lastError: snap.lastError,
      result: snap.result,
      exportedCarrierBase64: snap.exportedCarrierBase64,
      wasmBuildSha256: snap.wasmBuildSha256,
      shellVersion: snap.shellVersion,
      workerTelemetry: snap.workerTelemetry,
      externalNetworkRequests,
      cspViolations,
      consoleErrors: session.consoleErrors,
    };
  } finally {
    session.cdp.close();
    session.cleanup();
  }
}

async function runColdVsWarm(htmlPath, warmRepeats, chromeBin) {
  const coldRuns = [];
  const warmRuns = [];

  // Cold run 0 in its own fresh Chrome profile.
  const cold0 = await runReplayAndExport(htmlPath, chromeBin);
  coldRuns.push({
    runLabel: "cold-0",
    status: cold0.status,
    result: cold0.result,
    workerTelemetry: cold0.workerTelemetry,
    externalNetworkRequests: cold0.externalNetworkRequests,
    cspViolations: cold0.cspViolations,
    consoleErrors: [...cold0.consoleErrors],
  });

  // Cold run 1 in a second fresh Chrome profile, followed by `warmRepeats` warm replays
  // in the same tab.
  const session = await openColdOfflineBrowser(chromeBin, htmlPath);
  try {
    await waitForCondition(
      session.cdp,
      `window.__kenReader && ["verified","hypothetical","replayed","mismatch","unavailable","rejected","requires-evidence"].includes(window.__kenReader.status)`
    );
    await session.waitForPendingWorkerSetups();
    const cold1Snap = await snapshotReaderResult(session.cdp);
    coldRuns.push({
      runLabel: "cold-1",
      status: cold1Snap.status,
      result: cold1Snap.result,
      workerTelemetry: cold1Snap.workerTelemetry,
      externalNetworkRequests: session.networkRequests.filter(
        (r) => !isAllowedOfflineUrl(r.url, session.fileUrl)
      ),
      cspViolations: [...cold1Snap.readerCspViolations, ...session.cdpCspLogs],
      consoleErrors: [...session.consoleErrors],
    });

    for (let i = 0; i < warmRepeats; i += 1) {
      const prevLen = await session.cdp.evalJson(
        `window.__kenReader.stateHistory.length`
      );
      await session.cdp.evalJson(`(() => { window.__kenReader.replay(); return true; })()`);
      await waitForCondition(
        session.cdp,
        `window.__kenReader && window.__kenReader.stateHistory.length > ${prevLen + 1} && ["verified","hypothetical","replayed","mismatch","unavailable","rejected","requires-evidence"].includes(window.__kenReader.status)`
      );
      await session.waitForPendingWorkerSetups();
      const warmSnap = await snapshotReaderResult(session.cdp);
      warmRuns.push({
        runLabel: `warm-${i}`,
        status: warmSnap.status,
        result: warmSnap.result,
        workerTelemetry: warmSnap.workerTelemetry,
        externalNetworkRequests: session.networkRequests.filter(
          (r) => !isAllowedOfflineUrl(r.url, session.fileUrl)
        ),
        cspViolations: [...warmSnap.readerCspViolations, ...session.cdpCspLogs],
        consoleErrors: [...session.consoleErrors],
      });
    }

    if (session.workerMonitorErrors.length > 0) {
      throw new Error(
        `worker monitor errors: ${JSON.stringify(session.workerMonitorErrors)}`
      );
    }

    return {
      mode: "cold-vs-warm",
      browserVersion: session.browserVersion,
      v8Version: session.v8Version,
      nodeVersion: session.nodeVersion,
      wasmBuildSha256: cold0.wasmBuildSha256,
      coldRuns,
      warmRuns,
      consoleErrors: [...cold0.consoleErrors, ...session.consoleErrors],
    };
  } finally {
    session.cdp.close();
    session.cleanup();
  }
}

async function runDirectWasmProbe(wasmPath, reqBytes, cancelled, chromeBin) {
  const wasmBytes = readFileSync(wasmPath);
  const wasmBuildId = createHash("sha256").update(wasmBytes).digest("hex");
  const wasmB64 = Buffer.from(wasmBytes).toString("base64");
  const reqB64 = Buffer.from(reqBytes).toString("base64");

  const workerScript = `
"use strict";
const REQUIRED_EXPORTS = ${JSON.stringify(REQUIRED_WASM_EXPORTS)};
function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}
self.onmessage = function(ev) {
  try {
    const { wasmModule, reqBytes, cancelled } = ev.data;
    const imports = WebAssembly.Module.imports(wasmModule).map((imp) => ({
      module: imp.module,
      name: imp.name,
      kind: imp.kind,
    }));
    if (imports.length !== 0) {
      throw new Error("compiled WASM declared host imports: " + JSON.stringify(imports));
    }
    const exportsList = WebAssembly.Module.exports(wasmModule);
    const instance = new WebAssembly.Instance(wasmModule, {});
    const ex = instance.exports;
    for (let i = 0; i < REQUIRED_EXPORTS.length; i += 1) {
      if (!(REQUIRED_EXPORTS[i] in ex)) {
        throw new Error("missing required export: " + REQUIRED_EXPORTS[i]);
      }
    }
    ex.ken_wasm_reset_peak_live_bytes();
    ex.ken_wasm_set_cancelled(cancelled ? 1 : 0);
    const reqLen = reqBytes.byteLength;
    const reqPtr = ex.ken_wasm_alloc(reqLen) >>> 0;
    if (reqPtr === 0) {
      ex.ken_wasm_set_cancelled(0);
      throw new Error("ken_wasm_alloc returned null");
    }
    let handle = 0;
    const t0 = performance.now();
    try {
      new Uint8Array(ex.memory.buffer, reqPtr, reqLen).set(reqBytes);
      handle = ex.ken_wasm_execute(reqPtr, reqLen) >>> 0;
      if (handle === 0) throw new Error("ken_wasm_execute returned null handle");
      const respPtr = ex.ken_wasm_response_ptr(handle) >>> 0;
      const respLen = ex.ken_wasm_response_len(handle) >>> 0;
      if (respPtr === 0) throw new Error("ken_wasm_response_ptr returned null");
      const copy = new Uint8Array(respLen);
      copy.set(new Uint8Array(ex.memory.buffer, respPtr, respLen));
      const elapsedMs = performance.now() - t0;
      const respB64 = bytesToBase64(copy);
      ex.ken_wasm_set_cancelled(0);
      const freeRc = ex.ken_wasm_response_free(handle) >>> 0;
      handle = 0;
      if (freeRc !== 0) throw new Error("ken_wasm_response_free failed: " + freeRc);
      const deallocRc = ex.ken_wasm_dealloc(reqPtr, reqLen) >>> 0;
      if (deallocRc !== 0) throw new Error("ken_wasm_dealloc failed: " + deallocRc);
      self.postMessage({
        ok: true,
        responseBase64: respB64,
        imports,
        exportsCount: exportsList.length,
        abiVersion: ex.ken_wasm_abi_version() >>> 0,
        liveAllocationsAfter: ex.ken_wasm_live_allocations() >>> 0,
        liveBytesAfter: ex.ken_wasm_live_bytes() >>> 0,
        peakLiveBytes: ex.ken_wasm_peak_live_bytes() >>> 0,
        linearMemoryBytes: ex.memory.buffer.byteLength,
        elapsedMs,
      });
    } catch (innerErr) {
      ex.ken_wasm_set_cancelled(0);
      if (handle !== 0) ex.ken_wasm_response_free(handle);
      ex.ken_wasm_dealloc(reqPtr, reqLen);
      throw innerErr;
    }
  } catch (err) {
    self.postMessage({ ok: false, error: err && err.message ? String(err.message) : String(err) });
  }
};
`;

  const bootstrapScript = `
"use strict";
(function runProbe() {
  window.__kenProbeCspViolations = [];
  document.addEventListener("securitypolicyviolation", function(ev) {
    window.__kenProbeCspViolations.push({
      effectiveDirective: ev.effectiveDirective || "",
      blockedURI: ev.blockedURI || ""
    });
  });
  function decodeB64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }
  const wasmBytes = decodeB64(document.getElementById("probe-wasm").textContent.trim());
  const reqBytes = decodeB64(document.getElementById("probe-req").textContent.trim());
  const cancelled = document.getElementById("probe-cancelled").textContent.trim() === "true";
  const workerSrc = document.getElementById("probe-worker").textContent;
  const blobUrl = URL.createObjectURL(new Blob([workerSrc], { type: "text/javascript" }));
  const worker = new Worker(blobUrl);
  worker.onmessage = function(ev) {
    worker.terminate();
    URL.revokeObjectURL(blobUrl);
    if (ev.data && ev.data.ok) {
      window.__kenProbeDone = ev.data;
    } else {
      window.__kenProbeError = (ev.data && ev.data.error) || "worker probe failed";
    }
  };
  worker.onerror = function(err) {
    worker.terminate();
    URL.revokeObjectURL(blobUrl);
    window.__kenProbeError = err && err.message ? String(err.message) : "worker error";
  };
  WebAssembly.compile(wasmBytes).then(
    function(mod) {
      worker.postMessage({ wasmModule: mod, reqBytes, cancelled }, [reqBytes.buffer]);
    },
    function(err) {
      worker.terminate();
      URL.revokeObjectURL(blobUrl);
      window.__kenProbeError = String(err);
    }
  );
})();
`;

  const scriptSha = createHash("sha256").update(bootstrapScript, "utf8").digest("base64");
  const csp = `default-src 'none'; connect-src 'none'; script-src 'sha256-${scriptSha}' 'wasm-unsafe-eval'; worker-src blob:`;
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<title>KEN T12 Offline Browser WASM Probe</title>
</head>
<body>
<script id="probe-wasm" type="application/vnd.ken.wasm+base64">${wasmB64}</script>
<script id="probe-req" type="application/vnd.ken.request+base64">${reqB64}</script>
<script id="probe-cancelled" type="text/plain">${cancelled ? "true" : "false"}</script>
<script id="probe-worker" type="application/vnd.ken.worker+javascript">${workerScript}</script>
<script>${bootstrapScript}</script>
</body>
</html>`;

  const probeDir = mkdtempSync(join(tmpdir(), "ken-t12-direct-probe-"));
  const probeHtml = join(probeDir, "probe.html");
  writeFileSync(probeHtml, html, "utf8");

  let session;
  try {
    session = await openColdOfflineBrowser(chromeBin, probeHtml);
    await waitForCondition(
      session.cdp,
      `Boolean(window.__kenProbeDone || window.__kenProbeError)`
    );
    await session.waitForPendingWorkerSetups();
    const result = await session.cdp.evalJson(`({
      done: window.__kenProbeDone || null,
      error: window.__kenProbeError || null,
      cspViolations: window.__kenProbeCspViolations || [],
    })`);
    if (result.error || !result.done) {
      throw new Error(`browser direct WASM probe failed: ${result.error}`);
    }
    const externalNetworkRequests = session.networkRequests.filter(
      (r) => !isAllowedOfflineUrl(r.url, session.fileUrl)
    );
    const cspViolations = [...result.cspViolations, ...session.cdpCspLogs];
    if (session.workerMonitorErrors.length > 0) {
      throw new Error(
        `worker monitor errors: ${JSON.stringify(session.workerMonitorErrors)}`
      );
    }
    return {
      mode: "direct-wasm-probe",
      browserVersion: session.browserVersion,
      v8Version: session.v8Version,
      nodeVersion: session.nodeVersion,
      wasmBuildId,
      responseBase64: result.done.responseBase64,
      imports: result.done.imports,
      exportsCount: result.done.exportsCount,
      abiVersion: result.done.abiVersion,
      liveAllocationsAfter: result.done.liveAllocationsAfter,
      liveBytesAfter: result.done.liveBytesAfter,
      peakLiveBytes: result.done.peakLiveBytes,
      linearMemoryBytes: result.done.linearMemoryBytes,
      elapsedMs: result.done.elapsedMs,
      externalNetworkRequests,
      cspViolations,
      consoleErrors: session.consoleErrors,
    };
  } finally {
    if (session) {
      session.cdp.close();
      session.cleanup();
    }
    try {
      rmSync(probeDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length < 2) {
    process.stderr.write(
      "Usage: offline-browser-exam.mjs <replay-and-export|direct-wasm-probe|cold-vs-warm> <path> [args...]\n"
    );
    process.exit(2);
  }
  const [mode, targetPath, ...rest] = args;
  const chromeBin = findChromeBinary();

  let output;
  if (mode === "replay-and-export") {
    output = await runReplayAndExport(targetPath, chromeBin);
  } else if (mode === "direct-wasm-probe") {
    const reqBytes = new Uint8Array(readFileSync(0));
    const cancelled = rest.includes("--cancelled");
    output = await runDirectWasmProbe(targetPath, reqBytes, cancelled, chromeBin);
  } else if (mode === "cold-vs-warm") {
    const warmRepeats = Number.parseInt(rest[0] ?? "4", 10);
    if (!Number.isInteger(warmRepeats) || warmRepeats < 1 || warmRepeats > 20) {
      throw new Error(`invalid warm-repeats: ${rest[0]}`);
    }
    output = await runColdVsWarm(targetPath, warmRepeats, chromeBin);
  } else {
    throw new Error(`unknown mode: ${mode}`);
  }
  process.stdout.write(JSON.stringify(output));
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`${err && err.stack ? err.stack : String(err)}\n`);
  process.exit(1);
});
