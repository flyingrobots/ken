#!/usr/bin/env node
/**
 * Cold-profile offline browser smoke harness for KEN (`T08`, `RFC 13 §5`, `PR06`).
 *
 * Launches a local headless Chrome/Chromium binary in a brand-new temporary
 * `--user-data-dir` profile with:
 *   - Network emulation forced offline (`Network.emulateNetworkConditions({ offline: true })`)
 *   - Host resolution blocked (`--host-resolver-rules="MAP * ~NOTFOUND"`)
 *   - Background networking and extensions disabled
 *   - CDP `Network.enable` attached to BOTH the document page and auto-attached Web Workers
 *
 * Modes:
 *   node tools/wasm/offline-browser-smoke.mjs golden <html-path> [--screenshot <png-path>]
 *   node tools/wasm/offline-browser-smoke.mjs blocked-wasm <html-path>
 *   node tools/wasm/offline-browser-smoke.mjs blocked-csp-wasm <html-path>
 *   node tools/wasm/offline-browser-smoke.mjs script-disabled <html-path>
 *   node tools/wasm/offline-browser-smoke.mjs worker-terminated <html-path>
 *   node tools/wasm/offline-browser-smoke.mjs cancel-replay <html-path>
 *   node tools/wasm/offline-browser-smoke.mjs cold-stress <html-path> <iterations>
 */

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

function findChromeBinary() {
  if (process.env.KEN_CHROME_BIN && existsSync(process.env.KEN_CHROME_BIN)) {
    return process.env.KEN_CHROME_BIN;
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
    const timer = setTimeout(() => {
      rejectPromise(
        new Error(`timed out waiting for Chrome DevTools endpoint:\n${stderrBuf}`)
      );
    }, timeoutMs);

    chromeProc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString();
      const match = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        clearTimeout(timer);
        resolvePromise(match[1]);
      }
    });

    chromeProc.on("exit", (code) => {
      clearTimeout(timer);
      rejectPromise(
        new Error(`Chrome exited early with code ${code}:\n${stderrBuf}`)
      );
    });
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
    this.ws.onclose = () => {
      this.rejectAllPending("CDP WebSocket closed");
    };
    this.ws.onerror = () => {
      this.rejectAllPending("CDP WebSocket error");
    };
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

  send(method, params = {}, sessionId = undefined, timeoutMs = 15000) {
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
      this.ws.send(JSON.stringify(payload));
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

async function openColdOfflineBrowser({
  chromeBin,
  htmlPath,
  extraArgs = [],
  disableScripts = false,
  disableWasmAtStartup = false,
}) {
  const profileDir = mkdtempSync(join(tmpdir(), "ken-t08-chrome-profile-"));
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
    ...extraArgs,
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
    const targetsResp = await fetch(`${httpBase}/json/list`);
    const targets = await targetsResp.json();
    const pageTarget = targets.find((t) => t.type === "page");
    if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
      throw new Error("no page target found in Chrome DevTools");
    }

    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = (e) => rej(new Error(`WebSocket error: ${String(e)}`));
    });
    const cdp = new CdpSession(ws);

    const networkRequests = [];
    const cdpCspLogs = [];
    const consoleErrors = [];
    const workerMonitorErrors = [];
    const detachedSessions = new Set();
    const pendingWorkerSetups = new Set();
    let onWorkerAttachHook = null;
    let onDebuggerPausedHook = null;

    const isDetachedSessionError = (sid, err) => {
      if (detachedSessions.has(sid)) {
        return true;
      }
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
        const targetId = targetInfo.targetId || "";
        const targetType = targetInfo.type || "";
        const setupPromise = (async () => {
          try {
            await cdp.send("Network.enable", {}, sid);
            // Dedicated Web Workers inherit offline network emulation from the parent
            // page (plus `--host-resolver-rules=MAP * ~NOTFOUND` and CSP `connect-src 'none'`);
            // Chrome rejects `Network.emulateNetworkConditions` on `worker` targets with
            // `-32000 Not supported`. Apply it on non-worker attached targets and fail
            // closed if worker/target network monitor setup fails.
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
            if (
              targetType === "worker" &&
              typeof onWorkerAttachHook === "function"
            ) {
              await onWorkerAttachHook({ sessionId: sid, targetId, targetInfo });
            }
          } catch (err) {
            // Because `waitForDebuggerOnStart: true` holds the target paused until
            // `Runtime.runIfWaitingForDebugger`, a target that was already terminated
            // before setup completed never executed any code unmonitored. Any other
            // failure leaves a target unmonitored and must fail the smoke run.
            if (!isDetachedSessionError(sid, err)) {
              workerMonitorErrors.push({
                sessionId: sid,
                targetId,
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
                    targetId,
                    targetType,
                    error: `Runtime.runIfWaitingForDebugger: ${String(err && err.message ? err.message : err)}`,
                  });
                }
              });
          }
        })();
        pendingWorkerSetups.add(setupPromise);
        setupPromise.finally(() => {
          pendingWorkerSetups.delete(setupPromise);
        });
      } else if (msg.method === "Debugger.paused") {
        if (typeof onDebuggerPausedHook === "function") {
          onDebuggerPausedHook(msg);
        }
      } else if (msg.method === "Network.requestWillBeSent") {
        const req = msg.params.request || {};
        networkRequests.push({
          url: req.url || "",
          method: req.method || "",
          type: msg.params.type || "",
          initiatorUrl: (msg.params.initiator && msg.params.initiator.url) || "",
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
          cdpCspLogs.push({
            source: entry.source || "",
            level: entry.level || "",
            text,
          });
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
    if (disableScripts) {
      await cdp.send("Emulation.setScriptExecutionDisabled", { value: true });
    }
    if (disableWasmAtStartup) {
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
        source:
          'Object.defineProperty(globalThis, "WebAssembly", { value: undefined, configurable: false, writable: false });',
      });
    }

    const fileUrl = pathToFileURL(resolve(htmlPath)).href;
    await cdp.send("Page.navigate", { url: fileUrl });

    return {
      cdp,
      fileUrl,
      networkRequests,
      cdpCspLogs,
      consoleErrors,
      workerMonitorErrors,
      setWorkerAttachHook(fn) {
        onWorkerAttachHook = fn;
      },
      setDebuggerPausedHook(fn) {
        onDebuggerPausedHook = fn;
      },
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
    if (val) {
      return val;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  const diag = await cdp
    .evalJson(
      `({ status: document.documentElement.getAttribute("data-ken-status"), badge: document.getElementById("ken-replay-badge")?.textContent, detail: document.getElementById("ken-status-detail")?.textContent, err: window.__kenReader?.lastError ?? null })`
    )
    .catch(() => null);
  throw new Error(
    `timed out waiting for browser condition (${jsPredicate}); state=${JSON.stringify(diag)}`
  );
}

async function snapshotDomState(cdp) {
  return cdp.evalJson(`(() => {
    const badge = document.getElementById("ken-replay-badge");
    const staticEl = document.getElementById("ken-static-summary");
    const staticTextEl = document.getElementById("ken-static-summary-text");
    const noscriptEl = document.getElementById("ken-noscript-notice");
    const hypotheticalBanner = document.getElementById("ken-hypothetical-banner");
    const deltaTexts = Array.from(document.querySelectorAll("#ken-delta-list li")).map((li) => li.textContent.trim());
    const tableCells = Array.from(document.querySelectorAll("#ken-results-tbody td")).map((td) => td.textContent.trim());
    const status = badge ? badge.getAttribute("data-ken-status") : document.documentElement.getAttribute("data-ken-status") || "unknown";
    const badgeStyle = badge ? getComputedStyle(badge) : null;
    const staticRect = staticEl ? staticEl.getBoundingClientRect() : null;
    const noscriptRect = noscriptEl ? noscriptEl.getBoundingClientRect() : null;
    const reader = window.__kenReader || null;
    const res = reader && reader.lastResult ? reader.lastResult : null;
    const wasmMeta = document.querySelector('meta[name="ken-wasm-sha256"]');
    const shellMeta = document.querySelector('meta[name="ken-shell-version"]');
    return {
      status: status || "unknown",
      documentTitle: document.title || "",
      isCounterfactual: Boolean(res && res.isCounterfactual),
      hypotheticalBannerVisible: Boolean(
        hypotheticalBanner && hypotheticalBanner.getAttribute("data-ken-visible") === "true"
      ),
      hypotheticalBannerText: hypotheticalBanner ? hypotheticalBanner.textContent.trim() : "",
      deltaTexts,
      badgeText: badge ? badge.textContent.trim() : "",
      badgeIsGreen: status === "verified" && Boolean(badgeStyle && badgeStyle.backgroundColor !== "rgba(0, 0, 0, 0)"),
      staticSummaryVisible: Boolean(staticRect && staticRect.width > 0 && staticRect.height > 0),
      staticSummaryText: staticTextEl ? staticTextEl.textContent.trim() : "",
      noscriptVisible: Boolean(noscriptRect && noscriptRect.width > 0 && noscriptRect.height > 0),
      tableCells,
      rows: res && Array.isArray(res.rows) ? res.rows : [],
      resultDigest: res ? res.resultDigest : null,
      lineageRefs: res && Array.isArray(res.lineageRefs) ? res.lineageRefs : [],
      numericProfileId: res ? res.numericProfileId : null,
      numericProfileDigest: res ? res.numericProfileDigest : null,
      replayMatch: res ? res.replayMatch : null,
      sourceAuthentication: res ? res.sourceAuthentication : null,
      scenarioStatus: res ? res.scenarioStatus : null,
      artifactDigest: res ? res.carrierArtifactDigest : (document.getElementById("ken-fact-artifact-digest")?.textContent.trim() || null),
      shellDigestMeta: shellMeta ? shellMeta.getAttribute("content") : null,
      wasmBuildSha256: wasmMeta ? wasmMeta.getAttribute("content") : null,
      readerCspViolations: reader ? reader.cspViolations : [],
      stateHistory: reader ? reader.stateHistory : [status || "unknown"],
      workerTelemetry: reader ? reader.lastTelemetry : null,
    };
  })()`);
}

async function runSingleMode(mode, htmlPath, screenshotPath, chromeBin) {
  const disableWasmAtStartup = mode === "blocked-wasm";
  const disableScripts = mode === "script-disabled";
  const session = await openColdOfflineBrowser({
    chromeBin,
    htmlPath,
    extraArgs: [],
    disableScripts,
    disableWasmAtStartup,
  });

  try {
    const {
      cdp,
      fileUrl,
      networkRequests,
      cdpCspLogs,
      consoleErrors,
      workerMonitorErrors,
    } = session;
    let beforeCancelStatus = null;
    let afterCancelStatus = null;
    let workerDispatchedCount = 0;

    if (mode === "script-disabled") {
      await waitForCondition(
        cdp,
        `document.readyState === "complete" && Boolean(document.getElementById("ken-static-summary"))`
      );
    } else if (mode === "golden") {
      await waitForCondition(
        cdp,
        `window.__kenReader && (window.__kenReader.status === "verified" || window.__kenReader.status === "replayed" || window.__kenReader.status === "unavailable" || window.__kenReader.status === "mismatch")`
      );
    } else if (mode === "child-golden") {
      await waitForCondition(
        cdp,
        `window.__kenReader && (window.__kenReader.status === "hypothetical" || window.__kenReader.status === "mismatch" || window.__kenReader.status === "unavailable" || window.__kenReader.status === "rejected" || window.__kenReader.status === "requires-evidence")`
      );
    } else if (mode === "blocked-wasm" || mode === "blocked-csp-wasm") {
      await waitForCondition(
        cdp,
        `window.__kenReader && (window.__kenReader.status === "unavailable" || window.__kenReader.status === "verified")`
      );
    } else if (mode === "worker-terminated") {
      await waitForCondition(
        cdp,
        `window.__kenReader && (window.__kenReader.status === "verified" || window.__kenReader.status === "unavailable")`
      );
      // Arm a one-shot hook on the next real Web Worker spawned by `replay()` so
      // it throws an uncaught runtime error inside the worker thread on message
      // receipt, exercising the reader's genuine `worker.onerror` -> `enterUnavailable()`
      // recovery path (instead of bypassing it with `simulateWorkerTermination()`).
      let workerCrashInjected = false;
      session.setWorkerAttachHook(async ({ sessionId }) => {
        session.setWorkerAttachHook(null);
        const evalRes = await cdp.send(
          "Runtime.evaluate",
          {
            expression:
              'self.addEventListener("message", (ev) => { ev.stopImmediatePropagation(); throw new Error("injected real worker failure"); });',
          },
          sessionId
        );
        if (evalRes && evalRes.exceptionDetails) {
          throw new Error(
            `failed to arm real worker failure listener: ${JSON.stringify(evalRes.exceptionDetails)}`
          );
        }
        workerCrashInjected = true;
      });
      try {
        await cdp.evalJson(`(() => { window.__kenReader.replay(); return true; })()`);
        await waitForCondition(
          cdp,
          `window.__kenReader && window.__kenReader.status === "unavailable"`
        );
      } finally {
        session.setWorkerAttachHook(null);
      }
      if (!workerCrashInjected) {
        throw new Error(
          "worker-terminated probe did not attach and instrument a real Web Worker"
        );
      }
      const lastError = await cdp.evalJson(
        `window.__kenReader ? window.__kenReader.lastError : null`
      );
      if (
        typeof lastError !== "string" ||
        !lastError.includes("injected real worker failure")
      ) {
        throw new Error(
          `worker-terminated probe expected real worker.onerror recovery, got lastError=${JSON.stringify(lastError)}`
        );
      }
    } else if (mode === "cancel-replay") {
      // Wait for initial verified green badge, observe it, then run replay/cancel
      // stress cycles where each cancel fires strictly AFTER the Web Worker has
      // actually attached and received the `postMessage` replay request, verifying
      // no in-flight or late worker completion ever restores a stale green badge.
      await waitForCondition(
        cdp,
        `window.__kenReader && window.__kenReader.status === "verified"`
      );
      beforeCancelStatus = await cdp.evalJson(
        `document.getElementById("ken-replay-badge")?.getAttribute("data-ken-status")`
      );
      const cycles = 4;
      for (let i = 0; i < cycles; i += 1) {
        let armedSessionId = null;
        let resolvePaused = null;
        let rejectPaused = null;
        const pausedPromise = new Promise((res, rej) => {
          resolvePaused = res;
          rejectPaused = rej;
        });
        const pauseTimer = setTimeout(() => {
          rejectPaused(
            new Error(
              `timed out waiting for worker to receive replay request on cancel-replay cycle ${i}`
            )
          );
        }, 15000);

        session.setDebuggerPausedHook((msg) => {
          if (!armedSessionId || msg.sessionId !== armedSessionId) {
            return;
          }
          const topFrame =
            msg.params &&
            Array.isArray(msg.params.callFrames) &&
            msg.params.callFrames[0];
          session.setDebuggerPausedHook(null);
          clearTimeout(pauseTimer);
          resolvePaused({
            sessionId: msg.sessionId,
            callFrameId: topFrame ? topFrame.callFrameId : null,
          });
        });

        session.setWorkerAttachHook(async ({ sessionId }) => {
          session.setWorkerAttachHook(null);
          armedSessionId = sessionId;
          try {
            await cdp.send("Debugger.enable", {}, sessionId);
            const evalRes = await cdp.send(
              "Runtime.evaluate",
              {
                expression:
                  'self.__kenMessageDispatched = false; self.addEventListener("message", (ev) => { if (ev && ev.data && typeof ev.data.runId === "number") { self.__kenMessageDispatched = true; debugger; } });',
              },
              sessionId
            );
            if (evalRes && evalRes.exceptionDetails) {
              throw new Error(
                `failed to arm worker dispatch probe on cycle ${i}: ${JSON.stringify(evalRes.exceptionDetails)}`
              );
            }
          } catch (err) {
            clearTimeout(pauseTimer);
            session.setDebuggerPausedHook(null);
            rejectPaused(err);
            throw err;
          }
        });

        let paused;
        try {
          await cdp.evalJson(
            `(() => { window.__kenReader.replay({ cancelBeforeExec: ${i % 2 === 0 ? "true" : "false"} }); return true; })()`
          );
          paused = await pausedPromise;
        } finally {
          clearTimeout(pauseTimer);
          session.setDebuggerPausedHook(null);
          session.setWorkerAttachHook(null);
        }
        if (!paused.callFrameId) {
          throw new Error(
            `worker paused without a call frame on cancel-replay cycle ${i}`
          );
        }
        const dispatchedCheck = await cdp.send(
          "Debugger.evaluateOnCallFrame",
          {
            callFrameId: paused.callFrameId,
            expression: "Boolean(self.__kenMessageDispatched)",
            returnByValue: true,
          },
          paused.sessionId
        );
        if (!dispatchedCheck || !dispatchedCheck.result || !dispatchedCheck.result.value) {
          throw new Error(
            `worker paused before receiving replay message on cancel-replay cycle ${i}`
          );
        }
        workerDispatchedCount += 1;

        if (i < 2) {
          // Cancel while the worker is paused right inside `message` receipt,
          // then release the debugger if the worker has not yet terminated.
          await cdp.evalJson(
            `(() => { window.__kenReader.cancel("stress-cancel-cycle-${i}"); return true; })()`
          );
          await cdp
            .send("Debugger.resume", {}, paused.sessionId, 2000)
            .catch(() => {});
        } else {
          // Release the worker to begin executing WASM and cancel immediately
          // in flight, testing late/stale worker completion suppression.
          const resumePromise = cdp
            .send("Debugger.resume", {}, paused.sessionId, 2000)
            .catch(() => {});
          await cdp.evalJson(
            `(() => { window.__kenReader.cancel("stress-cancel-cycle-${i}"); return true; })()`
          );
          await resumePromise;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      // Allow time for any in-flight worker messages to arrive and verify they are discarded.
      await new Promise((r) => setTimeout(r, 180));
      afterCancelStatus = await cdp.evalJson(
        `document.getElementById("ken-replay-badge")?.getAttribute("data-ken-status")`
      );
      if (workerDispatchedCount !== cycles) {
        throw new Error(
          `cancel-replay expected ${cycles} worker dispatches, observed ${workerDispatchedCount}`
        );
      }
      if (afterCancelStatus !== "cancelled") {
        throw new Error(
          `cancel-replay expected afterCancelStatus === "cancelled", got ${JSON.stringify(afterCancelStatus)}`
        );
      }
    } else {
      throw new Error(`unknown browser smoke mode: ${mode}`);
    }

    await session.waitForPendingWorkerSetups();

    const snap = await snapshotDomState(cdp);
    if (screenshotPath) {
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(screenshotPath, Buffer.from(shot.data, "base64"));
    }

    const externalNetworkRequests = networkRequests.filter(
      (r) => !isAllowedOfflineUrl(r.url, fileUrl)
    );
    const cspViolations = [...snap.readerCspViolations, ...cdpCspLogs];

    if (mode === "cancel-replay" && (snap.status !== "cancelled" || snap.badgeIsGreen)) {
      throw new Error(
        `cancel-replay regressed after worker completion wait: status=${snap.status}, badgeIsGreen=${snap.badgeIsGreen}`
      );
    }

    if (workerMonitorErrors.length > 0) {
      throw new Error(
        `worker monitor setup failed (${workerMonitorErrors.length}): ${JSON.stringify(workerMonitorErrors)}`
      );
    }

    return {
      mode,
      status: snap.status,
      documentTitle: snap.documentTitle,
      isCounterfactual: snap.isCounterfactual,
      hypotheticalBannerVisible: snap.hypotheticalBannerVisible,
      hypotheticalBannerText: snap.hypotheticalBannerText,
      deltaTexts: snap.deltaTexts,
      badgeText: snap.badgeText,
      badgeIsGreen: snap.badgeIsGreen,
      staticSummaryVisible: snap.staticSummaryVisible,
      staticSummaryText: snap.staticSummaryText,
      noscriptVisible: snap.noscriptVisible,
      tableCells: snap.tableCells,
      rows: snap.rows,
      resultDigest: snap.resultDigest,
      lineageRefs: snap.lineageRefs,
      numericProfileId: snap.numericProfileId,
      numericProfileDigest: snap.numericProfileDigest,
      replayMatch: snap.replayMatch,
      sourceAuthentication: snap.sourceAuthentication,
      scenarioStatus: snap.scenarioStatus,
      artifactDigest: snap.artifactDigest,
      shellDigestMeta: snap.shellDigestMeta,
      wasmBuildSha256: snap.wasmBuildSha256,
      externalNetworkRequests,
      networkRequests,
      workerMonitorErrors,
      workerDispatchedCount,
      cspViolations,
      consoleErrors,
      stateHistory: snap.stateHistory,
      workerTelemetry: snap.workerTelemetry,
      beforeCancelStatus,
      afterCancelStatus,
    };
  } finally {
    session.cdp.close();
    session.cleanup();
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length < 2) {
    process.stderr.write(
      "Usage: offline-browser-smoke.mjs <golden|blocked-wasm|blocked-csp-wasm|script-disabled|worker-terminated|cancel-replay|cold-stress> <html-path> [args...]\n"
    );
    process.exit(2);
  }

  const [mode, htmlPath, ...rest] = args;
  const chromeBin = findChromeBinary();

  if (mode === "cold-stress") {
    const iterations = Number.parseInt(rest[0] ?? "3", 10);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 50) {
      throw new Error(`invalid cold-stress iterations: ${rest[0]}`);
    }
    const runs = [];
    const digests = new Set();
    for (let i = 0; i < iterations; i += 1) {
      const r = await runSingleMode("golden", htmlPath, null, chromeBin);
      runs.push(r);
      if (r.resultDigest) {
        digests.add(r.resultDigest);
      }
    }
    const report = {
      iterations,
      allVerified: runs.every((r) => r.status === "verified" && r.badgeIsGreen),
      allZeroExternalRequests: runs.every(
        (r) => r.externalNetworkRequests.length === 0
      ),
      allZeroWorkerMonitorErrors: runs.every(
        (r) => r.workerMonitorErrors.length === 0
      ),
      allZeroCspViolations: runs.every((r) => r.cspViolations.length === 0),
      distinctResultDigests: Array.from(digests).sort(),
      runs,
    };
    process.stdout.write(JSON.stringify(report));
    process.exit(0);
  }

  let screenshotPath = null;
  const shotIdx = rest.indexOf("--screenshot");
  if (shotIdx !== -1 && rest[shotIdx + 1]) {
    screenshotPath = rest[shotIdx + 1];
    const dir = resolve(screenshotPath, "..");
    mkdirSync(dir, { recursive: true });
  }

  const report = await runSingleMode(mode, htmlPath, screenshotPath, chromeBin);
  process.stdout.write(JSON.stringify(report));
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`${err && err.stack ? err.stack : String(err)}\n`);
  process.exit(1);
});
