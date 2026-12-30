#!/usr/bin/env node
/**
 * Cold-profile offline browser keyboard interaction and rapid-switch stress harness
 * for KEN (`T10`, `RFC 13 §1 & §5`, `PR01`, `EF07`).
 *
 * Drives a real headless Chrome/Chromium binary in a brand-new temporary profile with:
 *   - Network emulation forced offline (`Network.emulateNetworkConditions({ offline: true })`)
 *   - Host resolution blocked (`--host-resolver-rules="MAP * ~NOTFOUND"`)
 *   - Real CDP keyboard navigation (`Input.dispatchKeyEvent`: Tab / Enter / text entry)
 *   - Full keyboard transcript + visible vs ARIA-announced state capture at every step
 *
 * Modes:
 *   node tools/wasm/offline-reader-interaction.mjs golden-keyboard <html-path>
 *   node tools/wasm/offline-reader-interaction.mjs winners-only-keyboard <html-path>
 *   node tools/wasm/offline-reader-interaction.mjs rapid-switch-stress <html-path>
 */

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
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

function isAllowedOfflineUrl(url) {
  if (typeof url !== "string") return false;
  return (
    url === "about:blank" ||
    url.startsWith("file://") ||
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
    this.closedReason = null;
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
      this.closedReason = "CDP WebSocket closed";
      this.rejectAllPending(this.closedReason);
    };
    this.ws.onerror = () => {
      this.closedReason = "CDP WebSocket error";
      this.rejectAllPending(this.closedReason);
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
    if (this.closedReason) {
      return Promise.reject(new Error(`CDP ${method}: ${this.closedReason}`));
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
        this.pending.delete(id);
        clearTimeout(timer);
        rejectPromise(
          new Error(
            `CDP ${method} send failed: ${err && err.message ? err.message : String(err)}`
          )
        );
      }
    });
  }

  async evalJson(expression, timeoutMs = 15000) {
    const res = await this.send(
      "Runtime.evaluate",
      {
        expression,
        returnByValue: true,
        awaitPromise: true,
      },
      undefined,
      timeoutMs
    );
    if (res.exceptionDetails) {
      throw new Error(
        `page eval exception: ${JSON.stringify(res.exceptionDetails)}`
      );
    }
    return res.result ? res.result.value : undefined;
  }

  async pressKey(key, code, windowsVirtualKeyCode) {
    const downParams = {
      type: "keyDown",
      key,
      code,
      windowsVirtualKeyCode,
      nativeVirtualKeyCode: windowsVirtualKeyCode,
    };
    if (key === "Enter") {
      downParams.text = "\r";
      downParams.unmodifiedText = "\r";
    }
    await this.send("Input.dispatchKeyEvent", downParams);
    await this.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      key,
      code,
      windowsVirtualKeyCode,
      nativeVirtualKeyCode: windowsVirtualKeyCode,
    });
  }

  close() {
    this.closedReason = this.closedReason || "CDP session closed";
    this.rejectAllPending(this.closedReason);
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function openColdOfflineBrowser(chromeBin, htmlPath) {
  const profileDir = mkdtempSync(join(tmpdir(), "ken-t10-chrome-profile-"));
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
    const targetsResp = await fetch(`${httpBase}/json/list`);
    const targets = await targetsResp.json();
    const pageTarget = targets.find((t) => t.type === "page");
    if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
      throw new Error("no page target found in Chrome DevTools");
    }

    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      const openTimer = setTimeout(() => {
        rej(new Error("timed out connecting to Chrome page DevTools WebSocket"));
      }, 15000);
      ws.onopen = () => {
        clearTimeout(openTimer);
        res();
      };
      ws.onerror = (e) => {
        clearTimeout(openTimer);
        rej(new Error(`WebSocket error: ${String(e)}`));
      };
    });
    const cdp = new CdpSession(ws);

    const networkRequests = [];
    const cdpCspLogs = [];
    const consoleErrors = [];
    const workerMonitorErrors = [];
    const detachedSessions = new Set();
    const pendingWorkerSetups = new Set();
    let onWorkerAttachHook = null;

    const isDetachedSessionError = (sid, err) => {
      if (detachedSessions.has(sid)) {
        return true;
      }
      const text = String(err && err.message ? err.message : err);
      return (
        text.includes("Session with given id not found") ||
        text.includes("Target closed") ||
        text.includes("Inspected target navigated or closed") ||
        text.includes("CDP target session detached")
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
            // `Runtime.runIfWaitingForDebugger`, a target that terminated before
            // setup completed never executed unmonitored. Any other failure leaves
            // a target unmonitored and must fail the interaction run.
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
          cdpCspLogs.push({ source: entry.source || "", level: entry.level || "", text });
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
        consoleErrors.push(JSON.stringify(msg.params.exceptionDetails || "exception"));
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
      networkRequests,
      cdpCspLogs,
      consoleErrors,
      workerMonitorErrors,
      detachedSessions,
      isDetachedSessionError,
      setWorkerAttachHook(fn) {
        onWorkerAttachHook = fn;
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

async function waitForSettled(cdp, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const settled = await cdp.evalJson(
      `Boolean(window.__kenReader && window.__kenReader.status !== "unverified" && window.__kenReader.status !== "running")`
    );
    if (settled) {
      return;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  const diag = await cdp
    .evalJson(
      `({ status: window.__kenReader?.status, err: window.__kenReader?.lastError, badge: document.getElementById("ken-replay-badge")?.textContent })`
    )
    .catch(() => null);
  throw new Error(`timed out waiting for settled reader state: ${JSON.stringify(diag)}`);
}

async function tabToElement(cdp, targetId, transcript, maxTabs = 30) {
  for (let i = 0; i < maxTabs; i += 1) {
    const current = await cdp.evalJson(`(() => {
      const el = document.activeElement;
      return {
        id: el ? el.id : "",
        tag: el ? el.tagName : "",
        label: el ? (el.textContent || el.getAttribute("aria-label") || "").trim() : ""
      };
    })()`);
    if (current.id === targetId) {
      transcript.push({ key: "Focused", activeId: current.id, label: current.label });
      return;
    }
    await cdp.pressKey("Tab", "Tab", 9);
    const after = await cdp.evalJson(`(() => {
      const el = document.activeElement;
      return {
        id: el ? el.id : "",
        tag: el ? el.tagName : "",
        label: el ? (el.textContent || el.getAttribute("aria-label") || "").trim() : ""
      };
    })()`);
    transcript.push({ key: "Tab", activeId: after.id, label: after.label });
    if (after.id === targetId) {
      return;
    }
  }
  throw new Error(`keyboard Tab navigation failed to reach #${targetId} within ${maxTabs} presses`);
}

async function keyboardActivateButton(cdp, targetId, transcript) {
  await tabToElement(cdp, targetId, transcript);
  const beforeLen = await cdp.evalJson(`window.__kenReader.stateHistory.length`);
  await cdp.pressKey("Enter", "Enter", 13);
  transcript.push({ key: "Enter", activeId: targetId });

  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const done = await cdp.evalJson(
      `Boolean(window.__kenReader && window.__kenReader.stateHistory.length > ${beforeLen} && window.__kenReader.status !== "running")`
    );
    if (done) {
      return;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for keyboard action on #${targetId} to settle`);
}

async function keyboardSubmitQuestion(cdp, sqlText, transcript) {
  await tabToElement(cdp, "ken-question-input", transcript);
  await cdp.evalJson(`(() => { const el = document.getElementById("ken-question-input"); if (el) el.value = ""; return true; })()`);
  await cdp.send("Input.insertText", { text: sqlText });
  transcript.push({ key: "TypeText", activeId: "ken-question-input", text: sqlText });
  const beforeLen = await cdp.evalJson(`window.__kenReader.stateHistory.length`);
  await cdp.pressKey("Enter", "Enter", 13);
  transcript.push({ key: "Enter", activeId: "ken-question-input" });

  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const done = await cdp.evalJson(
      `Boolean(window.__kenReader && window.__kenReader.stateHistory.length > ${beforeLen} && window.__kenReader.status !== "running")`
    );
    if (done) {
      return;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for SQL question submission to settle`);
}

async function snapshotStep(cdp, stepName) {
  return cdp.evalJson(`(() => {
    const reader = window.__kenReader || {};
    const res = reader.lastResult || null;
    const badge = document.getElementById("ken-replay-badge");
    const status = badge ? badge.getAttribute("data-ken-status") : "unknown";
    const banner = document.getElementById("ken-hypothetical-banner");
    const announcer = document.getElementById("ken-live-announcer");
    const detail = document.getElementById("ken-status-detail");
    const tableCells = Array.from(document.querySelectorAll("#ken-results-tbody td")).map((td) => td.textContent.trim());
    const deltaTexts = Array.from(document.querySelectorAll("#ken-delta-list li")).map((li) => li.textContent.trim());
    return {
      step: ${JSON.stringify(stepName)},
      status: status || "unknown",
      badgeText: badge ? badge.textContent.trim() : "",
      badgeIsGreen: status === "verified",
      operationKind: res ? res.operationKind : (reader.activeOperationKind || null),
      operationLabel: res ? res.operationLabel : (reader.activeOperationLabel || null),
      isCounterfactual: Boolean(res && res.isCounterfactual),
      hypotheticalBannerVisible: Boolean(
        banner &&
          banner.getAttribute("data-ken-visible") === "true" &&
          banner.textContent.trim().length > 0
      ),
      hypotheticalBannerText: banner ? banner.textContent.trim() : "",
      documentTitle: document.title,
      liveAnnouncement: announcer ? announcer.textContent.trim() : "",
      visibleDetail: detail ? detail.textContent.trim() : "",
      requestFootprintDigest: res ? res.requestFootprintDigest : null,
      derivedQuestionDigest: res ? (res.derivedQuestionDigest || null) : null,
      queryIrDigest: res ? (res.queryIrDigest || null) : null,
      resultDigest: res ? (res.resultDigest || null) : null,
      isPreview: Boolean(res && res.isPreview),
      artifactDigest: res ? (res.carrierArtifactDigest || null) : null,
      evidenceCoverageStatus: res ? res.evidenceCoverageStatus : null,
      evidenceCoverageSummary: res ? (res.evidenceCoverageSummary || "") : "",
      covBaselineText: document.getElementById("ken-cov-baseline")?.textContent.trim() || "",
      covFilterText: document.getElementById("ken-cov-filter")?.textContent.trim() || "",
      covRetractText: document.getElementById("ken-cov-retract")?.textContent.trim() || "",
      rows: res && Array.isArray(res.rows) ? res.rows : [],
      tableCells,
      deltaTexts,
      questionHistory: Array.isArray(reader.questionHistory) ? reader.questionHistory : [],
      pageText: document.body ? document.body.innerText : "",
    };
  })()`);
}

async function runReaderActionAndWait(cdp, jsCall) {
  const beforeLen = await cdp.evalJson(`window.__kenReader.stateHistory.length`);
  await cdp.evalJson(jsCall);
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const done = await cdp.evalJson(
      `Boolean(window.__kenReader && window.__kenReader.stateHistory.length > ${beforeLen} && window.__kenReader.status !== "running")`
    );
    if (done) {
      return;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`timed out waiting for reader action to settle: ${jsCall}`);
}

async function runMode(mode, htmlPath, chromeBin) {
  const session = await openColdOfflineBrowser(chromeBin, htmlPath);
  const transcript = [];
  const steps = [];
  let finalStep = null;

  try {
    const {
      cdp,
      networkRequests,
      cdpCspLogs,
      consoleErrors,
      workerMonitorErrors,
    } = session;
    await waitForSettled(cdp);
    steps.push(await snapshotStep(cdp, "baseline"));

    if (mode === "golden-keyboard") {
      await keyboardActivateButton(cdp, "ken-btn-filter-g1", transcript);
      steps.push(await snapshotStep(cdp, "filter-g1"));

      await keyboardActivateButton(cdp, "ken-btn-retract-source", transcript);
      steps.push(await snapshotStep(cdp, "retract-correction"));

      await keyboardActivateButton(cdp, "ken-btn-reset", transcript);
      steps.push(await snapshotStep(cdp, "reset"));
    } else if (mode === "winners-only-keyboard") {
      await keyboardActivateButton(cdp, "ken-btn-filter-g1", transcript);
      steps.push(await snapshotStep(cdp, "filter-g1"));

      await keyboardActivateButton(cdp, "ken-btn-reset", transcript);
      steps.push(await snapshotStep(cdp, "reset-before-retract"));

      await keyboardActivateButton(cdp, "ken-btn-retract-source", transcript);
      steps.push(await snapshotStep(cdp, "retract-unavailable"));

      await keyboardSubmitQuestion(
        cdp,
        "SELECT group, SUM(value) AS total FROM bronze.items GROUP BY group ORDER BY group ASC",
        transcript
      );
      steps.push(await snapshotStep(cdp, "unsupported-question"));

      await keyboardActivateButton(cdp, "ken-btn-reset", transcript);
      steps.push(await snapshotStep(cdp, "reset-after"));
    } else if (mode === "rapid-switch-stress") {
      // Dispatch rapid overlapping worker requests ending on an unsupported SQL refusal.
      // Deterministically hold stale worker responses (`runId < expectedActiveRunId`)
      // until the active refusal settles, then release them and wait (with a bounded
      // deadline) for every dispatched worker to complete and be accounted for before
      // snapshotting the final state (`CR-14`).
      const expectedStaleCount = 6;
      const baseRunId = await cdp.evalJson(
        `(() => {
          const log = window.__kenReader ? window.__kenReader.announcementLog : [];
          return log.length > 0 ? log[log.length - 1].runId : 0;
        })()`
      );
      const staleBefore = await cdp.evalJson(
        `window.__kenReader ? window.__kenReader.staleResponsesDropped : 0`
      );
      const expectedActiveRunId = Number(baseRunId) + expectedStaleCount + 1;
      const stressWorkerSessions = new Set();
      let gateOpened = false;

      session.setWorkerAttachHook(async ({ sessionId }) => {
        stressWorkerSessions.add(sessionId);
        const evalRes = await cdp.send(
          "Runtime.evaluate",
          {
            expression: `(() => {
              const origPostMessage = self.postMessage.bind(self);
              self.__kenGateOpen = ${gateOpened ? "true" : "false"};
              self.__kenHeldResponses = [];
              self.__kenReleaseHeldResponses = () => {
                self.__kenGateOpen = true;
                const queued = self.__kenHeldResponses.splice(0);
                for (const item of queued) {
                  origPostMessage(item);
                }
                return queued.length;
              };
              self.postMessage = function wrappedPostMessage(payload, transfer) {
                if (
                  !self.__kenGateOpen &&
                  payload &&
                  typeof payload.runId === "number" &&
                  payload.runId < ${expectedActiveRunId}
                ) {
                  self.__kenHeldResponses.push(payload);
                  return;
                }
                return origPostMessage(payload, transfer);
              };
            })()`,
          },
          sessionId
        );
        if (evalRes && evalRes.exceptionDetails) {
          throw new Error(
            `failed to arm stale-worker coordination gate: ${JSON.stringify(evalRes.exceptionDetails)}`
          );
        }
      });

      try {
        const dispatchedRunId = await cdp.evalJson(`(() => {
          const r = window.__kenReader;
          const opts = { overlapWorkers: true };
          r.resetBaseline(opts);
          r.filterGroup("g1", opts);
          r.retractSource(opts);
          r.resetBaseline(opts);
          r.filterGroup("g1", opts);
          r.retractSource(opts);
          r.askQuestion("SELECT group, PERCENTILE(value) AS total FROM items GROUP BY group", opts);
          const log = r.announcementLog || [];
          return log.length > 0 ? log[log.length - 1].runId : 0;
        })()`);
        if (dispatchedRunId !== expectedActiveRunId) {
          throw new Error(
            `rapid-switch-stress expected active runId=${expectedActiveRunId}, got ${dispatchedRunId}`
          );
        }

        // 1. Wait (bounded deadline) for the active unsupported-SQL refusal to settle
        //    while stale responses are deterministically held behind the gate.
        const activeDeadline = Date.now() + 20000;
        let activeSettled = false;
        while (Date.now() < activeDeadline) {
          const activeState = await cdp.evalJson(`(() => {
            const r = window.__kenReader;
            if (!r) return null;
            const log = r.announcementLog || [];
            const last = log.length > 0 ? log[log.length - 1] : null;
            return {
              status: r.status,
              opKind: r.activeOperationKind,
              lastRunId: last ? last.runId : 0,
              lastStatus: last ? last.status : null,
            };
          })()`);
          if (
            activeState &&
            activeState.opKind === "askQuestion" &&
            activeState.lastRunId === expectedActiveRunId &&
            activeState.status !== "running" &&
            activeState.status !== "unverified"
          ) {
            activeSettled = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 20));
        }
        if (!activeSettled) {
          throw new Error(
            `timed out waiting for active refusal (runId=${expectedActiveRunId}) to settle`
          );
        }

        // 2. Confirm at least one stale worker completed and is held behind the gate
        //    strictly AFTER the active refusal settled.
        const holdDeadline = Date.now() + 20000;
        let heldStaleCount = 0;
        while (Date.now() < holdDeadline) {
          heldStaleCount = 0;
          for (const sid of Array.from(stressWorkerSessions)) {
            if (session.detachedSessions.has(sid)) {
              continue;
            }
            try {
              const res = await cdp.send(
                "Runtime.evaluate",
                {
                  expression:
                    "Array.isArray(self.__kenHeldResponses) ? self.__kenHeldResponses.length : 0",
                  returnByValue: true,
                },
                sid,
                5000
              );
              heldStaleCount += Number(res && res.result ? res.result.value : 0);
            } catch (err) {
              if (!session.isDetachedSessionError(sid, err)) {
                throw err;
              }
            }
          }
          if (heldStaleCount >= 1) {
            break;
          }
          await new Promise((r) => setTimeout(r, 20));
        }
        if (heldStaleCount < 1) {
          throw new Error(
            "rapid-switch-stress failed to hold at least one stale worker response past active refusal settlement"
          );
        }

        // 3. Open the gate and release all held stale responses across live workers.
        gateOpened = true;
        for (const sid of Array.from(stressWorkerSessions)) {
          if (session.detachedSessions.has(sid)) {
            continue;
          }
          try {
            await cdp.send(
              "Runtime.evaluate",
              {
                expression:
                  "typeof self.__kenReleaseHeldResponses === 'function' ? self.__kenReleaseHeldResponses() : 0",
                returnByValue: true,
              },
              sid,
              5000
            );
          } catch (err) {
            if (!session.isDetachedSessionError(sid, err)) {
              throw err;
            }
          }
        }

        // 4. Wait (bounded deadline) for every dispatched stale worker to finish and
        //    be accounted for by the reader's stale-response guard before snapshotting.
        const drainDeadline = Date.now() + 20000;
        const targetDropped = Number(staleBefore) + expectedStaleCount;
        let observedDropped = Number(staleBefore);
        while (Date.now() < drainDeadline) {
          observedDropped = await cdp.evalJson(
            `window.__kenReader ? window.__kenReader.staleResponsesDropped : 0`
          );
          if (observedDropped >= targetDropped) {
            break;
          }
          // Release any worker that attached right around gate opening.
          for (const sid of Array.from(stressWorkerSessions)) {
            if (session.detachedSessions.has(sid)) {
              continue;
            }
            await cdp
              .send(
                "Runtime.evaluate",
                {
                  expression:
                    "typeof self.__kenReleaseHeldResponses === 'function' ? self.__kenReleaseHeldResponses() : 0",
                  returnByValue: true,
                },
                sid,
                2000
              )
              .catch((err) => {
                if (!session.isDetachedSessionError(sid, err)) {
                  throw err;
                }
              });
          }
          await new Promise((r) => setTimeout(r, 20));
        }
        if (observedDropped < targetDropped) {
          throw new Error(
            `timed out waiting for all ${expectedStaleCount} stale workers to finish (observed staleResponsesDropped=${observedDropped}, expected >= ${targetDropped})`
          );
        }
      } finally {
        session.setWorkerAttachHook(null);
      }

      finalStep = await snapshotStep(cdp, "rapid-switch-final");
      steps.push(finalStep);
    } else if (mode === "z01-portable-questions") {
      const payloadBefore = await cdp.evalJson(
        `document.getElementById("ken-investigation-payload")?.textContent || ""`
      );
      const paramSql =
        "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily WHERE repo = $repo AND day >= $day_start AND day < $day_end GROUP BY repo";
      const twoDayParams = {
        repo: { kind: "string", value: "flyingrobots/ken" },
        day_start: { kind: "string", value: "2026-01-01" },
        day_end: { kind: "string", value: "2026-01-03" },
      };
      const threeDayParams = {
        repo: { kind: "string", value: "flyingrobots/ken" },
        day_start: { kind: "string", value: "2026-01-01" },
        day_end: { kind: "string", value: "2026-01-04" },
      };

      await runReaderActionAndWait(
        cdp,
        `(() => { window.__kenReader.askQuestion(${JSON.stringify(paramSql)}, { parameters: ${JSON.stringify(twoDayParams)} }); return true; })()`
      );
      steps.push(await snapshotStep(cdp, "z01-two-day-param"));

      await runReaderActionAndWait(
        cdp,
        `(() => { window.__kenReader.askQuestion(${JSON.stringify(paramSql)}, { parameters: ${JSON.stringify(threeDayParams)} }); return true; })()`
      );
      steps.push(await snapshotStep(cdp, "z01-three-day-param"));

      await runReaderActionAndWait(
        cdp,
        `(() => { window.__kenReader.askQuestion(${JSON.stringify(paramSql)}, { parameters: ${JSON.stringify(threeDayParams)}, preview: true }); return true; })()`
      );
      steps.push(await snapshotStep(cdp, "z01-three-day-preview"));

      await runReaderActionAndWait(
        cdp,
        `(() => { window.__kenReader.askQuestion(${JSON.stringify(paramSql)}, { parameters: ${JSON.stringify(threeDayParams)}, preview: false }); return true; })()`
      );
      steps.push(await snapshotStep(cdp, "z01-three-day-after-preview"));

      await runReaderActionAndWait(
        cdp,
        `(() => { window.__kenReader.askQuestion(${JSON.stringify(paramSql)}, { parameters: ${JSON.stringify(twoDayParams)}, factSelector: ["secret-fact-raw-9f8e7d6c"] }); return true; })()`
      );
      steps.push(await snapshotStep(cdp, "z01-unauthorized-selector"));

      const payloadAfter = await cdp.evalJson(
        `document.getElementById("ken-investigation-payload")?.textContent || ""`
      );
      const outerHtmlAfter = await cdp.evalJson(`document.documentElement.outerHTML`);
      finalStep = {
        payloadUnchanged: payloadBefore === payloadAfter && payloadBefore.length > 0,
        leakedRawSecretId: outerHtmlAfter.includes("secret-fact-raw-9f8e7d6c"),
      };
    } else {
      throw new Error(`unknown interaction mode: ${mode}`);
    }

    await session.waitForPendingWorkerSetups();
    if (workerMonitorErrors.length > 0) {
      throw new Error(
        `worker monitor setup failed (${workerMonitorErrors.length}): ${JSON.stringify(workerMonitorErrors)}`
      );
    }

    const readerCspViolations = await cdp.evalJson(
      `window.__kenReader ? window.__kenReader.cspViolations : []`
    );
    const staleResponsesDropped = await cdp.evalJson(
      `window.__kenReader ? window.__kenReader.staleResponsesDropped : 0`
    );
    const externalNetworkRequests = networkRequests.filter(
      (r) => !isAllowedOfflineUrl(r.url)
    );

    return {
      mode,
      steps,
      keyboardTranscript: transcript,
      externalNetworkRequests,
      cspViolations: [...readerCspViolations, ...cdpCspLogs],
      consoleErrors,
      workerMonitorErrors,
      staleResponsesDropped,
      finalStep,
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
      "Usage: offline-reader-interaction.mjs <golden-keyboard|winners-only-keyboard|rapid-switch-stress> <html-path>\n"
    );
    process.exit(2);
  }
  const [mode, htmlPath] = args;
  const chromeBin = findChromeBinary();
  const report = await runMode(mode, htmlPath, chromeBin);
  process.stdout.write(JSON.stringify(report));
}

main().catch((err) => {
  process.stderr.write(`${err && err.stack ? err.stack : String(err)}\n`);
  process.exit(1);
});
