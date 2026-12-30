"use strict";

(function bootKenOfflineReader() {
  const DEFAULT_TIMEOUT_MS = 30000;
  const cspViolations = [];
  const stateHistory = ["unverified"];

  let activeRunId = 0;
  let activeWorker = null;
  let activeBlobUrl = null;
  let activeTimer = null;
  let currentStatus = "unverified";
  let lastResult = null;
  let lastError = null;
  let lastTelemetry = null;
  let cachedWasmBytes = null;

  const badgeEl = document.getElementById("ken-replay-badge");
  const detailEl = document.getElementById("ken-status-detail");
  const resultsHeadEl = document.getElementById("ken-results-thead");
  const resultsBodyEl = document.getElementById("ken-results-tbody");
  const resultsEmptyEl = document.getElementById("ken-results-empty");
  const factTransportEl = document.getElementById("ken-fact-transport");
  const factMatchEl = document.getElementById("ken-fact-match");
  const factAuthEl = document.getElementById("ken-fact-auth");
  const factScenarioEl = document.getElementById("ken-fact-scenario");
  const factProfileEl = document.getElementById("ken-fact-profile");
  const factResultDigestEl = document.getElementById("ken-fact-result-digest");
  const factLineageEl = document.getElementById("ken-fact-lineage");
  const btnReplay = document.getElementById("ken-btn-replay");
  const btnCancel = document.getElementById("ken-btn-cancel");

  function setText(el, value) {
    if (el) {
      el.textContent = value;
    }
  }

  function clearResultsTable(message) {
    if (resultsHeadEl) {
      resultsHeadEl.textContent = "";
    }
    if (resultsBodyEl) {
      resultsBodyEl.textContent = "";
    }
    setText(resultsEmptyEl, message);
    if (resultsEmptyEl) {
      resultsEmptyEl.hidden = false;
    }
  }

  function updateFactsOnReset(matchLabel) {
    setText(factTransportEl, "Not yet verified");
    setText(factMatchEl, matchLabel);
    setText(factAuthEl, "Offline local carrier only · zero source credentials");
    setText(factScenarioEl, "Pending offline replay");
    setText(factProfileEl, "Pending");
    setText(factResultDigestEl, "Pending");
    setText(factLineageEl, "Pending");
  }

  function setStatus(status, badgeText, detailText) {
    currentStatus = status;
    stateHistory.push(status);
    document.documentElement.setAttribute("data-ken-status", status);
    if (badgeEl) {
      badgeEl.setAttribute("data-ken-status", status);
      badgeEl.textContent = badgeText;
    }
    setText(detailEl, detailText || "");
    if (status !== "verified" && status !== "replayed") {
      lastResult = null;
      clearResultsTable(detailText || "No verified recomputed results available.");
    }
  }

  function cleanupActiveWorker() {
    if (activeTimer !== null) {
      clearTimeout(activeTimer);
      activeTimer = null;
    }
    if (activeWorker !== null) {
      try {
        activeWorker.terminate();
      } catch (_err) {
        // Ignore termination errors during cleanup.
      }
      activeWorker = null;
    }
    if (activeBlobUrl !== null) {
      try {
        URL.revokeObjectURL(activeBlobUrl);
      } catch (_err) {
        // Ignore revocation errors.
      }
      activeBlobUrl = null;
    }
  }

  function decodeBase64ToBytes(b64Text) {
    const cleaned = b64Text.replace(/[\t\n\f\r ]+/g, "");
    if (cleaned.length === 0) {
      throw new Error("embedded base64 asset is empty");
    }
    const binary = atob(cleaned);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function formatExactWireValue(val) {
    if (val === null || val === undefined) {
      return "NULL";
    }
    if (typeof val === "object" && !Array.isArray(val)) {
      if (val.$type === "ken.int/v1") {
        return String(val.value);
      }
      if (val.$type === "ken.rational/v1") {
        return String(val.num) + "/" + String(val.den);
      }
      if (val.$type === "ken.binary64/v1") {
        return String(val.value);
      }
    }
    return String(val);
  }

  function renderRecomputedRows(rows) {
    if (!resultsHeadEl || !resultsBodyEl) {
      return;
    }
    resultsHeadEl.textContent = "";
    resultsBodyEl.textContent = "";
    if (!Array.isArray(rows) || rows.length === 0) {
      setText(resultsEmptyEl, "Query returned 0 rows.");
      if (resultsEmptyEl) {
        resultsEmptyEl.hidden = false;
      }
      return;
    }
    if (resultsEmptyEl) {
      resultsEmptyEl.hidden = true;
    }

    const colSet = Object.create(null);
    const cols = [];
    for (let i = 0; i < rows.length; i += 1) {
      const fields = rows[i] && rows[i].fields ? rows[i].fields : {};
      const keys = Object.keys(fields);
      for (let j = 0; j < keys.length; j += 1) {
        if (!colSet[keys[j]]) {
          colSet[keys[j]] = true;
          cols.push(keys[j]);
        }
      }
    }
    cols.sort();

    const headRow = document.createElement("tr");
    for (let i = 0; i < cols.length; i += 1) {
      const th = document.createElement("th");
      th.textContent = cols[i];
      headRow.appendChild(th);
    }
    const linTh = document.createElement("th");
    linTh.textContent = "evidenceRefs";
    headRow.appendChild(linTh);
    resultsHeadEl.appendChild(headRow);

    for (let r = 0; r < rows.length; r += 1) {
      const tr = document.createElement("tr");
      const fields = rows[r] && rows[r].fields ? rows[r].fields : {};
      for (let c = 0; c < cols.length; c += 1) {
        const td = document.createElement("td");
        const rawValue = Object.prototype.hasOwnProperty.call(fields, cols[c])
          ? fields[cols[c]]
          : null;
        td.textContent = formatExactWireValue(rawValue);
        tr.appendChild(td);
      }
      const linTd = document.createElement("td");
      const refs = Array.isArray(rows[r].evidenceRefs) ? rows[r].evidenceRefs : [];
      linTd.textContent = refs.join(", ");
      tr.appendChild(linTd);
      resultsBodyEl.appendChild(tr);
    }
  }

  function enterUnavailable(reason) {
    activeRunId += 1;
    cleanupActiveWorker();
    lastError = String(reason || "WASM engine unavailable");
    lastTelemetry = null;
    updateFactsOnReset("Unavailable");
    setStatus(
      "unavailable",
      "Replay unavailable · WASM engine blocked or terminated",
      "Engine unavailable: " + lastError + ". The unverified static summary above remains legible."
    );
  }

  function cancelReplay(reason) {
    activeRunId += 1;
    cleanupActiveWorker();
    lastError = String(reason || "cancelled by reader");
    lastTelemetry = null;
    updateFactsOnReset("Cancelled");
    setStatus(
      "cancelled",
      "Replay cancelled · no verified result",
      "Replay was cancelled (" + lastError + "). No verified output is active; the unverified static summary remains legible."
    );
  }

  function simulateWorkerTermination() {
    enterUnavailable("worker terminated unexpectedly");
  }

  function startReplay(options) {
    const opts = options || {};
    cleanupActiveWorker();
    activeRunId += 1;
    const myRunId = activeRunId;
    lastError = null;
    lastTelemetry = null;
    updateFactsOnReset("Running");
    setStatus(
      "running",
      "Replaying in bounded WASM worker...",
      "Verifying embedded .ken v2 carrier and executing admitted query inside isolated worker."
    );

    if (typeof WebAssembly === "undefined") {
      enterUnavailable("WebAssembly is disabled or blocked in this browser");
      return;
    }
    if (typeof Worker === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined") {
      enterUnavailable("Web Workers are unavailable in this browser");
      return;
    }

    const payloadEl = document.getElementById("ken-investigation-payload");
    const wasmEl = document.getElementById("ken-wasm-engine");
    const workerSrcEl = document.getElementById("ken-worker-source");
    if (!payloadEl || !wasmEl || !workerSrcEl) {
      enterUnavailable("embedded carrier, WASM engine, or worker source element is missing");
      return;
    }

    let wasmBytesCopy;
    let carrierBase64;
    try {
      carrierBase64 = payloadEl.textContent.replace(/[\t\n\f\r ]+/g, "");
      if (carrierBase64.length === 0) {
        throw new Error("inert carrier payload is empty");
      }
      if (cachedWasmBytes === null) {
        cachedWasmBytes = decodeBase64ToBytes(wasmEl.textContent);
      }
      wasmBytesCopy = new Uint8Array(cachedWasmBytes.byteLength);
      wasmBytesCopy.set(cachedWasmBytes);
    } catch (err) {
      enterUnavailable("failed to decode embedded offline assets: " + String(err));
      return;
    }

    const reqObj = {
      version: "ken.wasm-request/v1",
      operation: {
        kind: "replayInvestigation",
        carrierBase64: carrierBase64
      }
    };
    if (opts.budgetOverrides && typeof opts.budgetOverrides === "object") {
      reqObj.limits = opts.budgetOverrides;
    }
    const reqUtf8 = new TextEncoder().encode(JSON.stringify(reqObj));

    try {
      const workerSource = workerSrcEl.textContent;
      const blob = new Blob([workerSource], { type: "text/javascript" });
      activeBlobUrl = URL.createObjectURL(blob);
      const worker = new Worker(activeBlobUrl);
      activeWorker = worker;

      const timeoutMs =
        typeof opts.timeoutMs === "number" && opts.timeoutMs > 0
          ? opts.timeoutMs
          : DEFAULT_TIMEOUT_MS;
      activeTimer = setTimeout(function onWorkerTimeout() {
        if (myRunId !== activeRunId) {
          return;
        }
        enterUnavailable("bounded worker exceeded timeout (" + timeoutMs + "ms)");
      }, timeoutMs);

      worker.onmessage = function onMainMessage(event) {
        if (myRunId !== activeRunId) {
          return;
        }
        const msg = event.data || {};
        if (msg.runId !== myRunId) {
          return;
        }
        cleanupActiveWorker();

        if (msg.kind === "unavailable") {
          enterUnavailable(msg.reason || "WASM engine unavailable");
          return;
        }

        try {
          const parsed = JSON.parse(msg.responseText);
          if (parsed.status === "error") {
            const code = parsed.error && parsed.error.code ? parsed.error.code : "ERROR";
            const message = parsed.error && parsed.error.message ? parsed.error.message : "unknown error";
            if (code === "CANCELLED") {
              cancelReplay("worker reported CANCELLED");
            } else {
              enterUnavailable(code + ": " + message);
            }
            return;
          }

          const res = parsed.result;
          lastResult = res;
          lastTelemetry = msg.telemetry || null;

          setText(factTransportEl, res.offlineComplete ? "Verified .ken v2 carrier (offline complete)" : "Incomplete");
          setText(factMatchEl, String(res.replayMatch));
          setText(factAuthEl, String(res.sourceAuthentication || "offline-local-only"));
          setText(factScenarioEl, String(res.scenarioStatus || "observed-baseline"));
          setText(
            factProfileEl,
            String(res.numericProfileId) + " (" + String(res.numericProfileDigest).slice(0, 16) + "...)"
          );
          setText(factResultDigestEl, String(res.resultDigest));
          setText(
            factLineageEl,
            Array.isArray(res.lineageRefs) ? res.lineageRefs.join(", ") : ""
          );

          if (res.replayMatch === "matched") {
            renderRecomputedRows(res.rows);
            setStatus(
              "verified",
              "Verified offline replay",
              "Recomputed " + res.rows.length + " row(s) from embedded Parley-vous history via bounded Rust WASM worker."
            );
          } else if (res.replayMatch === "notProvided") {
            renderRecomputedRows(res.rows);
            setStatus(
              "replayed",
              "Replayed offline · no expected commitment",
              "Recomputed " + res.rows.length + " row(s) offline; no expected commitment was embedded."
            );
          } else {
            setStatus(
              "mismatch",
              "Replay mismatch detected",
              "Recomputed canonical result disagreed with embedded expected commitment."
            );
          }
        } catch (parseErr) {
          enterUnavailable("malformed worker response: " + String(parseErr));
        }
      };

      worker.onerror = function onMainWorkerError(errEvent) {
        if (myRunId !== activeRunId) {
          return;
        }
        const msg = errEvent && errEvent.message ? errEvent.message : "worker startup or execution error";
        enterUnavailable(msg);
      };

      const reqUtf8Copy = reqUtf8;
      WebAssembly.compile(wasmBytesCopy).then(
        function onCompiled(wasmModule) {
          if (myRunId !== activeRunId || activeWorker !== worker) {
            return;
          }
          try {
            worker.postMessage(
              {
                runId: myRunId,
                wasmModule: wasmModule,
                requestUtf8Bytes: reqUtf8Copy,
                cancelBeforeExec: Boolean(opts.cancelBeforeExec)
              },
              [reqUtf8Copy.buffer]
            );
          } catch (postErr) {
            enterUnavailable(
              "failed to dispatch WASM module to worker: " +
                (postErr && postErr.message ? postErr.message : String(postErr))
            );
          }
        },
        function onCompileError(compileErr) {
          if (myRunId !== activeRunId) {
            return;
          }
          enterUnavailable(
            "WebAssembly compilation blocked or failed: " +
              (compileErr && compileErr.message ? compileErr.message : String(compileErr))
          );
        }
      );
    } catch (spawnErr) {
      enterUnavailable("failed to start bounded worker: " + String(spawnErr));
    }
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const buttons = document.querySelectorAll("[data-ken-theme-btn]");
    for (let i = 0; i < buttons.length; i += 1) {
      const btn = buttons[i];
      const active = btn.getAttribute("data-ken-theme-btn") === theme;
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    }
  }

  document.addEventListener("securitypolicyviolation", function onCspViolation(ev) {
    cspViolations.push({
      blockedURI: ev.blockedURI || "",
      violatedDirective: ev.violatedDirective || "",
      effectiveDirective: ev.effectiveDirective || "",
      disposition: ev.disposition || ""
    });
    if (
      currentStatus === "running" &&
      (ev.effectiveDirective === "script-src" || ev.effectiveDirective === "worker-src")
    ) {
      enterUnavailable("CSP blocked " + ev.effectiveDirective);
    }
  });

  if (btnReplay) {
    btnReplay.addEventListener("click", function onReplayClick() {
      startReplay();
    });
  }
  if (btnCancel) {
    btnCancel.addEventListener("click", function onCancelClick() {
      cancelReplay("user clicked cancel");
    });
  }

  const themeBtns = document.querySelectorAll("[data-ken-theme-btn]");
  for (let i = 0; i < themeBtns.length; i += 1) {
    themeBtns[i].addEventListener("click", function onThemeClick(ev) {
      const target = ev.currentTarget;
      const mode = target.getAttribute("data-ken-theme-btn") || "system";
      applyTheme(mode);
    });
  }

  window.__kenReader = {
    get status() {
      return currentStatus;
    },
    get lastResult() {
      return lastResult;
    },
    get lastError() {
      return lastError;
    },
    get lastTelemetry() {
      return lastTelemetry;
    },
    get cspViolations() {
      return cspViolations.slice();
    },
    get stateHistory() {
      return stateHistory.slice();
    },
    replay: function replay(opts) {
      startReplay(opts);
    },
    cancel: function cancel(reason) {
      cancelReplay(reason);
    },
    simulateWorkerTermination: function simulateTerm() {
      simulateWorkerTermination();
    },
    setTheme: function setTheme(mode) {
      applyTheme(mode);
    }
  };

  const autoReplayMeta = document.querySelector('meta[name="ken-auto-replay"]');
  const shouldAutoReplay = !autoReplayMeta || autoReplayMeta.getAttribute("content") !== "false";
  if (shouldAutoReplay) {
    startReplay();
  }
})();
