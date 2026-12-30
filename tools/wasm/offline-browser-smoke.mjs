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
        if (msg.error) {
          entry.reject(new Error(`CDP ${entry.method}: ${JSON.stringify(msg.error)}`));
        } else {
          entry.resolve(msg.result);
        }
      } else {
        for (const fn of this.listeners) {
          fn(msg);
        }
      }
    };
  }

  onEvent(fn) {
    this.listeners.push(fn);
  }

  send(method, params = {}, sessionId = undefined) {
    return new Promise((resolvePromise, rejectPromise) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve: resolvePromise, reject: rejectPromise, method });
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

    cdp.onEvent((msg) => {
      if (msg.method === "Target.attachedToTarget") {
        const sid = msg.params.sessionId;
        (async () => {
          try {
            await cdp.send("Network.enable", {}, sid);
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
          } catch {
            // Best-effort worker network instrumentation; always resume debugger below.
          } finally {
            await cdp
              .send("Runtime.runIfWaitingForDebugger", {}, sid)
              .catch(() => {});
          }
        })();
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

    return { cdp, fileUrl, networkRequests, cdpCspLogs, consoleErrors, cleanup };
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
    const { cdp, fileUrl, networkRequests, cdpCspLogs, consoleErrors } = session;
    let beforeCancelStatus = null;
    let afterCancelStatus = null;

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
      await cdp.evalJson(`(() => { window.__kenReader.replay(); window.__kenReader.simulateWorkerTermination(); return true; })()`);
      await waitForCondition(
        cdp,
        `window.__kenReader && window.__kenReader.status === "unavailable"`
      );
    } else if (mode === "cancel-replay") {
      // Wait for initial verified green badge, observe it, then run rapid replay/cancel
      // stress cycles during history resolution & sorting, verifying no late worker
      // response ever restores a stale green badge.
      await waitForCondition(
        cdp,
        `window.__kenReader && window.__kenReader.status === "verified"`
      );
      beforeCancelStatus = await cdp.evalJson(
        `document.getElementById("ken-replay-badge")?.getAttribute("data-ken-status")`
      );
      for (let i = 0; i < 4; i += 1) {
        await cdp.evalJson(`(() => {
          window.__kenReader.replay({ cancelBeforeExec: ${i % 2 === 0 ? "true" : "false"} });
          window.__kenReader.cancel("stress-cancel-cycle-${i}");
          return true;
        })()`);
        await new Promise((r) => setTimeout(r, 25));
      }
      // Allow time for any in-flight worker messages to arrive and verify they are discarded.
      await new Promise((r) => setTimeout(r, 180));
      afterCancelStatus = await cdp.evalJson(
        `document.getElementById("ken-replay-badge")?.getAttribute("data-ken-status")`
      );
    } else {
      throw new Error(`unknown browser smoke mode: ${mode}`);
    }

    const snap = await snapshotDomState(cdp);
    if (screenshotPath) {
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      writeFileSync(screenshotPath, Buffer.from(shot.data, "base64"));
    }

    const externalNetworkRequests = networkRequests.filter(
      (r) => !isAllowedOfflineUrl(r.url, fileUrl)
    );
    const cspViolations = [...snap.readerCspViolations, ...cdpCspLogs];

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
