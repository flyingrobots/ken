"use strict";

(function bootKenOfflineReader() {
  const DEFAULT_TIMEOUT_MS = 30000;
  const cspViolations = [];
  const stateHistory = ["unverified"];
  const announcementLog = [];
  const questionHistory = [];
  const baseTitle = document.title;

  let activeRunId = 0;
  let activeWorker = null;
  let activeBlobUrl = null;
  let activeTimer = null;
  const liveWorkers = new Set();
  const liveBlobUrls = new Set();
  let currentStatus = "unverified";
  let currentOperationKind = null;
  let currentOperationLabel = null;
  let lastResult = null;
  let lastError = null;
  let lastTelemetry = null;
  let cachedWasmBytes = null;
  let cachedRetractableTargets = [];
  let cachedFilterableGroups = [];
  let staleResponsesDropped = 0;

  const badgeEl = document.getElementById("ken-replay-badge");
  const announcerEl = document.getElementById("ken-live-announcer");
  const detailEl = document.getElementById("ken-status-detail");
  const hypotheticalBannerEl = document.getElementById("ken-hypothetical-banner");
  const resultsHeadingEl = document.getElementById("ken-results-heading");
  const deltaListEl = document.getElementById("ken-delta-list");
  const resultsHeadEl = document.getElementById("ken-results-thead");
  const resultsBodyEl = document.getElementById("ken-results-tbody");
  const resultsEmptyEl = document.getElementById("ken-results-empty");
  const factOperationEl = document.getElementById("ken-fact-operation");
  const factTransportEl = document.getElementById("ken-fact-transport");
  const factCoverageEl = document.getElementById("ken-fact-coverage");
  const factFootprintEl = document.getElementById("ken-fact-footprint");
  const factQuestionDigestEl = document.getElementById("ken-fact-question-digest");
  const factQueryIrDigestEl = document.getElementById("ken-fact-query-ir-digest");
  const factPublicationStateEl = document.getElementById("ken-fact-publication-state");
  const factMatchEl = document.getElementById("ken-fact-match");
  const factAuthEl = document.getElementById("ken-fact-auth");
  const factScenarioEl = document.getElementById("ken-fact-scenario");
  const factProfileEl = document.getElementById("ken-fact-profile");
  const factResultDigestEl = document.getElementById("ken-fact-result-digest");
  const factLineageEl = document.getElementById("ken-fact-lineage");
  const covBaselineEl = document.getElementById("ken-cov-baseline");
  const covFilterEl = document.getElementById("ken-cov-filter");
  const covRetractEl = document.getElementById("ken-cov-retract");
  const covQuestionEl = document.getElementById("ken-cov-question");
  const btnReplay = document.getElementById("ken-btn-replay");
  const btnCancel = document.getElementById("ken-btn-cancel");
  const btnFilterG1 = document.getElementById("ken-btn-filter-g1");
  const btnRetractSource = document.getElementById("ken-btn-retract-source");
  const btnReset = document.getElementById("ken-btn-reset");
  const questionForm = document.getElementById("ken-question-form");
  const questionInput = document.getElementById("ken-question-input");
  const questionParamsInput = document.getElementById("ken-question-params");
  const questionPreviewInput = document.getElementById("ken-question-preview");
  const historyListEl = document.getElementById("ken-history-list");
  const historyEmptyEl = document.getElementById("ken-history-empty");

  function setText(el, value) {
    if (el) {
      el.textContent = value;
    }
  }

  function announceState(message) {
    const text = String(message || "");
    setText(announcerEl, text);
    announcementLog.push({
      runId: activeRunId,
      status: currentStatus,
      operationKind: currentOperationKind,
      operationLabel: currentOperationLabel,
      text: text
    });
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

  function clearDeltaList() {
    if (deltaListEl) {
      deltaListEl.textContent = "";
      deltaListEl.setAttribute("data-ken-visible", "false");
    }
  }

  function setHypotheticalPresentation(isCounterfactual, label, operationLabel) {
    if (isCounterfactual) {
      const prefix = "[HYPOTHETICAL]";
      const titled =
        baseTitle.indexOf(prefix) === 0 ? baseTitle : prefix + " " + baseTitle;
      document.title = titled + " — " + (operationLabel || "Counterfactual");
      if (hypotheticalBannerEl) {
        hypotheticalBannerEl.setAttribute("data-ken-visible", "true");
        hypotheticalBannerEl.textContent =
          (label || "Hypothetical scenario") + " · observed baseline carrier is unchanged.";
      }
      setText(
        resultsHeadingEl,
        "Hypothetical results · " + (operationLabel || "Counterfactual")
      );
    } else {
      document.title = baseTitle;
      if (hypotheticalBannerEl) {
        hypotheticalBannerEl.setAttribute("data-ken-visible", "false");
        hypotheticalBannerEl.textContent = "";
      }
      setText(resultsHeadingEl, "Recomputed offline results");
    }
  }

  function updateFactsOnReset(matchLabel, operationLabel) {
    setText(factOperationEl, operationLabel || "Pending");
    setText(factTransportEl, "Not yet verified");
    setText(factCoverageEl, "Pending");
    setText(factFootprintEl, "Pending");
    setText(factQuestionDigestEl, "None");
    setText(factQueryIrDigestEl, "Pending");
    setText(factPublicationStateEl, "Local only · parent carrier unchanged");
    setText(factMatchEl, matchLabel);
    setText(factAuthEl, "Offline local carrier only · zero source credentials");
    setText(factScenarioEl, "Pending offline replay");
    setText(factProfileEl, "Pending");
    setText(factResultDigestEl, "Pending");
    setText(factLineageEl, "Pending");
    if (covQuestionEl) {
      covQuestionEl.setAttribute("data-ken-cov-status", "pending");
      covQuestionEl.textContent = "New SQL question · Fresh admission required per question";
    }
  }

  function setStatus(status, badgeText, detailText, keepResults) {
    currentStatus = status;
    stateHistory.push(status);
    document.documentElement.setAttribute("data-ken-status", status);
    if (badgeEl) {
      badgeEl.setAttribute("data-ken-status", status);
      badgeEl.textContent = badgeText;
    }
    setText(detailEl, detailText || "");
    if (!keepResults) {
      clearDeltaList();
      clearResultsTable(detailText || "No verified recomputed results available.");
    }
    const announced = detailText ? badgeText + " — " + detailText : badgeText;
    announceState(announced);
  }

  function terminateWorkerHandle(worker, blobUrl) {
    if (worker) {
      liveWorkers.delete(worker);
      try {
        worker.terminate();
      } catch (_err) {
        // Ignore termination errors during cleanup.
      }
    }
    if (blobUrl) {
      liveBlobUrls.delete(blobUrl);
      try {
        URL.revokeObjectURL(blobUrl);
      } catch (_err) {
        // Ignore revocation errors.
      }
    }
  }

  function cleanupActiveWorker(keepOverlapping) {
    if (activeTimer !== null) {
      clearTimeout(activeTimer);
      activeTimer = null;
    }
    if (!keepOverlapping) {
      terminateWorkerHandle(activeWorker, activeBlobUrl);
      activeWorker = null;
      activeBlobUrl = null;
      liveWorkers.forEach(function eachWorker(w) {
        try {
          w.terminate();
        } catch (_err) {
          // Ignore termination errors.
        }
      });
      liveWorkers.clear();
      liveBlobUrls.forEach(function eachUrl(u) {
        try {
          URL.revokeObjectURL(u);
        } catch (_err) {
          // Ignore revocation errors.
        }
      });
      liveBlobUrls.clear();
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

  function renderDeltaList(deltas, operationKind) {
    if (!deltaListEl) {
      return;
    }
    deltaListEl.textContent = "";
    if (!Array.isArray(deltas) || deltas.length === 0) {
      deltaListEl.setAttribute("data-ken-visible", "false");
      return;
    }
    const absentReason =
      operationKind === "retractSourceAssertion" ? "retracted" : "filtered";
    for (let i = 0; i < deltas.length; i += 1) {
      const d = deltas[i];
      const li = document.createElement("li");
      if (d.status === "absent") {
        li.textContent =
          "group " +
          String(d.group) +
          ": " +
          String(d.baseline) +
          " -> absent (" +
          absentReason +
          ")";
      } else if (d.delta !== null && d.delta !== undefined) {
        li.textContent =
          "group " +
          String(d.group) +
          ": " +
          String(d.baseline) +
          " -> " +
          String(d.current) +
          " (delta " +
          String(d.delta) +
          ")";
      } else {
        li.textContent =
          "group " +
          String(d.group) +
          ": " +
          String(d.baseline || "absent") +
          " -> " +
          String(d.current || "absent");
      }
      deltaListEl.appendChild(li);
    }
    deltaListEl.setAttribute("data-ken-visible", "true");
  }

  function renderCoverageCapabilities(capabilities, activeOpKind, activeStatus, activeSummary) {
    if (!Array.isArray(capabilities)) {
      return;
    }
    const map = {
      baseline: covBaselineEl,
      filterResultRows: covFilterEl,
      retractSourceAssertion: covRetractEl,
      askQuestion: covQuestionEl
    };
    for (let i = 0; i < capabilities.length; i += 1) {
      const cap = capabilities[i];
      const el = map[cap.operationKind];
      if (!el) {
        continue;
      }
      let status = cap.status;
      let summary = cap.summary;
      if (cap.operationKind === "askQuestion" && activeOpKind === "askQuestion" && activeStatus) {
        status = activeStatus;
        summary = activeSummary || summary;
      }
      el.setAttribute("data-ken-cov-status", String(status));
      el.textContent = String(cap.operationLabel) + " · " + String(summary);
    }
  }

  function enterUnavailable(reason) {
    activeRunId += 1;
    cleanupActiveWorker(false);
    lastResult = null;
    lastError = String(reason || "WASM engine unavailable");
    lastTelemetry = null;
    setHypotheticalPresentation(false, null, null);
    updateFactsOnReset("Unavailable", currentOperationLabel || "Offline replay");
    setStatus(
      "unavailable",
      "Replay unavailable · WASM engine blocked or terminated",
      "Engine unavailable: " + lastError + ". The unverified static summary above remains legible.",
      false
    );
  }

  function cancelReplay(reason) {
    activeRunId += 1;
    cleanupActiveWorker(false);
    lastResult = null;
    lastError = String(reason || "cancelled by reader");
    lastTelemetry = null;
    setHypotheticalPresentation(false, null, null);
    updateFactsOnReset("Cancelled", currentOperationLabel || "Offline replay");
    setStatus(
      "cancelled",
      "Replay cancelled · no verified result",
      "Replay was cancelled (" + lastError + "). No verified output is active; the unverified static summary remains legible.",
      false
    );
  }

  function simulateWorkerTermination() {
    enterUnavailable("worker terminated unexpectedly");
  }

  function appendQuestionHistory(res) {
    const evidenceCoverageStatus = String(res.evidenceCoverageStatus || "unknown");
    const resultDigest = res.resultDigest ? String(res.resultDigest) : null;
    const isExecutedPreview = Boolean(
      res.isPreview && evidenceCoverageStatus !== "rejected" && Boolean(resultDigest)
    );
    const entry = {
      sequence: questionHistory.length + 1,
      parentArtifactDigest: res.carrierArtifactDigest ? String(res.carrierArtifactDigest) : null,
      derivedQuestionDigest: res.derivedQuestionDigest ? String(res.derivedQuestionDigest) : null,
      queryIrDigest: res.queryIrDigest ? String(res.queryIrDigest) : null,
      requestFootprintDigest: res.requestFootprintDigest ? String(res.requestFootprintDigest) : null,
      evidenceCoverageStatus: evidenceCoverageStatus,
      isPreview: isExecutedPreview,
      resultDigest: resultDigest,
      rowCount: Array.isArray(res.rows) ? res.rows.length : 0,
      localOnly: true,
      parentPreserved: Boolean(res.baselinePreserved)
    };
    questionHistory.push(entry);
    if (historyEmptyEl) {
      historyEmptyEl.hidden = true;
    }
    if (historyListEl) {
      const li = document.createElement("li");
      li.setAttribute("data-ken-cov-status", entry.evidenceCoverageStatus);
      li.setAttribute("data-ken-is-preview", entry.isPreview ? "true" : "false");
      if (entry.derivedQuestionDigest) {
        li.setAttribute("data-ken-question-digest", entry.derivedQuestionDigest);
      }
      if (entry.resultDigest) {
        li.setAttribute("data-ken-result-digest", entry.resultDigest);
      }
      const shortDigest = entry.derivedQuestionDigest
        ? entry.derivedQuestionDigest.slice(0, 12) + "..."
        : "none";
      const modeTag =
        entry.isPreview &&
        entry.evidenceCoverageStatus !== "rejected" &&
        Boolean(entry.resultDigest)
          ? "preview"
          : entry.evidenceCoverageStatus;
      const summary = String(res.safeReason || res.evidenceCoverageSummary || modeTag);
      li.textContent =
        "#" +
        String(entry.sequence) +
        " · " +
        modeTag +
        " · q=" +
        shortDigest +
        " · " +
        summary +
        " (local only)";
      historyListEl.appendChild(li);
    }
  }

  function applyOperationResult(res, telemetry) {
    lastResult = res;
    lastTelemetry = telemetry || null;
    currentOperationKind = String(res.operationKind || "baseline");
    currentOperationLabel = String(res.operationLabel || "Published baseline query");

    if (Array.isArray(res.filterableGroups)) {
      cachedFilterableGroups = res.filterableGroups.slice();
    }
    if (Array.isArray(res.retractableTargets)) {
      cachedRetractableTargets = res.retractableTargets.slice();
    }

    renderCoverageCapabilities(
      res.availableOperations,
      res.operationKind,
      res.evidenceCoverageStatus,
      res.evidenceCoverageSummary
    );

    setText(factOperationEl, currentOperationLabel);
    setText(
      factTransportEl,
      String(res.transportIntegrity || (res.offlineComplete ? "Verified .ken v2 carrier (offline complete)" : "Incomplete"))
    );
    setText(
      factCoverageEl,
      String(res.evidenceCoverageStatus) + " · " + String(res.evidenceCoverageSummary || "")
    );
    setText(factFootprintEl, res.requestFootprintDigest ? String(res.requestFootprintDigest) : "None");
    setText(
      factQuestionDigestEl,
      res.derivedQuestionDigest ? String(res.derivedQuestionDigest) : "None"
    );
    setText(factQueryIrDigestEl, res.queryIrDigest ? String(res.queryIrDigest) : "None");
    setText(factPublicationStateEl, "Local only · parent carrier unchanged");
    setText(factMatchEl, String(res.replayMatch));
    setText(factAuthEl, String(res.sourceAuthentication || "offline-local-only"));
    setText(factScenarioEl, String(res.scenarioStatus || "observed-baseline"));
    setText(
      factProfileEl,
      String(res.numericProfileId) + " (" + String(res.numericProfileDigest).slice(0, 16) + "...)"
    );
    setText(factResultDigestEl, res.resultDigest ? String(res.resultDigest) : "None");
    setText(
      factLineageEl,
      Array.isArray(res.lineageRefs) && res.lineageRefs.length > 0 ? res.lineageRefs.join(", ") : "None"
    );

    if (res.operationKind === "askQuestion") {
      appendQuestionHistory(res);
    }

    if (res.isPreview && res.evidenceCoverageStatus !== "rejected" && Boolean(res.resultDigest)) {
      setHypotheticalPresentation(false, null, null);
      renderRecomputedRows(res.rows);
      clearDeltaList();
      setText(resultsHeadingEl, "Unverified preview over released rows (local only)");
      const reason = String(
        res.safeReason ||
          res.evidenceCoverageSummary ||
          "Preview over released rows only · source completeness not established"
      );
      setStatus("preview", reason, reason, true);
      return;
    }

    if (res.evidenceCoverageStatus === "requiresEvidence") {
      setHypotheticalPresentation(false, null, null);
      const reason = String(res.safeReason || res.evidenceCoverageSummary || "Required evidence not embedded");
      setStatus("requires-evidence", reason, reason, false);
      return;
    }

    if (res.evidenceCoverageStatus === "rejected") {
      setHypotheticalPresentation(false, null, null);
      const reason = String(res.safeReason || res.evidenceCoverageSummary || "Operation rejected");
      setStatus("rejected", reason, reason, false);
      return;
    }

    if (res.operationKind === "baseline") {
      setHypotheticalPresentation(false, null, null);
      if (res.replayMatch === "matched") {
        renderRecomputedRows(res.rows);
        clearDeltaList();
        setStatus(
          "verified",
          "Verified · " + String(res.evidenceCoverageSummary || "Published total"),
          "Recomputed " +
            res.rows.length +
            " row(s) from embedded inputs via bounded Rust WASM worker.",
          true
        );
      } else if (res.replayMatch === "notProvided") {
        renderRecomputedRows(res.rows);
        clearDeltaList();
        setStatus(
          "replayed",
          "Replayed offline · no expected commitment",
          "Recomputed " + res.rows.length + " row(s) offline; no expected commitment was embedded.",
          true
        );
      } else {
        lastResult = null;
        setStatus(
          "mismatch",
          "Replay mismatch detected",
          "Recomputed canonical result disagreed with embedded expected commitment.",
          false
        );
      }
      return;
    }

    if (res.isCounterfactual) {
      if (res.replayMatch === "mismatch") {
        lastResult = null;
        setHypotheticalPresentation(true, res.hypotheticalLabel, res.operationLabel);
        setStatus(
          "mismatch",
          "Replay mismatch detected",
          "Recomputed canonical counterfactual result disagreed with embedded expected commitment.",
          false
        );
        return;
      }
      setHypotheticalPresentation(true, res.hypotheticalLabel, res.operationLabel);
      renderRecomputedRows(res.rows);
      renderDeltaList(res.deltaSummary, res.operationKind);
      setStatus(
        "hypothetical",
        String(res.hypotheticalLabel || ("Hypothetical · " + res.operationLabel)),
        String(res.evidenceCoverageSummary || ("Counterfactual " + res.operationLabel + " completed.")),
        true
      );
      return;
    }

    setHypotheticalPresentation(false, null, null);
    renderRecomputedRows(res.rows);
    clearDeltaList();
    setStatus(
      "ad-hoc",
      "Ad-hoc question · " + String(res.operationLabel),
      String(res.evidenceCoverageSummary || "New SQL question evaluated offline."),
      true
    );
  }

  function startReaderOperation(actionRequest, options) {
    const opts = options || {};
    const keepOverlapping = Boolean(opts.overlapWorkers);
    cleanupActiveWorker(keepOverlapping);
    activeRunId += 1;
    const myRunId = activeRunId;

    currentOperationKind = String(actionRequest && actionRequest.action ? actionRequest.action : "baseline");
    currentOperationLabel =
      currentOperationKind === "filterResultRows"
        ? "Filter result rows"
        : currentOperationKind === "retractSourceAssertion"
          ? "Retract source assertion"
          : currentOperationKind === "askQuestion" ||
              currentOperationKind === "askPortableQuestion"
            ? "New SQL question"
            : "Published baseline query";

    // Immediately clear any prior green badge, rows, and hypothetical banner before starting.
    lastResult = null;
    lastError = null;
    lastTelemetry = null;
    setHypotheticalPresentation(false, null, null);
    updateFactsOnReset("Running", currentOperationLabel);
    setStatus(
      "running",
      "Running " + currentOperationLabel + " in bounded WASM worker...",
      "Deriving fresh footprint and evaluating " + currentOperationLabel + " in isolated worker.",
      false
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
        kind: "evaluateReaderOperation",
        carrierBase64: carrierBase64,
        request: actionRequest
      }
    };
    if (opts.budgetOverrides && typeof opts.budgetOverrides === "object") {
      reqObj.limits = opts.budgetOverrides;
    }
    const reqUtf8 = new TextEncoder().encode(JSON.stringify(reqObj));

    let createdBlobUrl = null;
    try {
      const workerSource = workerSrcEl.textContent;
      const blob = new Blob([workerSource], { type: "text/javascript" });
      const blobUrl = URL.createObjectURL(blob);
      createdBlobUrl = blobUrl;
      liveBlobUrls.add(blobUrl);
      const worker = new Worker(blobUrl);
      liveWorkers.add(worker);
      activeWorker = worker;
      activeBlobUrl = blobUrl;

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
        const msg = event.data || {};
        if (myRunId !== activeRunId || msg.runId !== activeRunId) {
          staleResponsesDropped += 1;
          terminateWorkerHandle(worker, blobUrl);
          return;
        }
        if (activeTimer !== null) {
          clearTimeout(activeTimer);
          activeTimer = null;
        }
        terminateWorkerHandle(worker, blobUrl);
        if (activeWorker === worker) {
          activeWorker = null;
          activeBlobUrl = null;
        }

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

          applyOperationResult(parsed.result, msg.telemetry);
        } catch (parseErr) {
          enterUnavailable("malformed worker response: " + String(parseErr));
        }
      };

      worker.onerror = function onMainWorkerError(errEvent) {
        if (myRunId !== activeRunId) {
          staleResponsesDropped += 1;
          terminateWorkerHandle(worker, blobUrl);
          return;
        }
        const msg = errEvent && errEvent.message ? errEvent.message : "worker startup or execution error";
        enterUnavailable(msg);
      };

      const reqUtf8Copy = reqUtf8;
      WebAssembly.compile(wasmBytesCopy).then(
        function onCompiled(wasmModule) {
          if (!keepOverlapping && myRunId !== activeRunId) {
            terminateWorkerHandle(worker, blobUrl);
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
            if (myRunId !== activeRunId) {
              staleResponsesDropped += 1;
              terminateWorkerHandle(worker, blobUrl);
              return;
            }
            enterUnavailable(
              "failed to dispatch WASM module to worker: " +
                (postErr && postErr.message ? postErr.message : String(postErr))
            );
          }
        },
        function onCompileError(compileErr) {
          if (myRunId !== activeRunId) {
            terminateWorkerHandle(worker, blobUrl);
            return;
          }
          enterUnavailable(
            "WebAssembly compilation blocked or failed: " +
              (compileErr && compileErr.message ? compileErr.message : String(compileErr))
          );
        }
      );
    } catch (spawnErr) {
      if (createdBlobUrl && activeBlobUrl !== createdBlobUrl) {
        terminateWorkerHandle(null, createdBlobUrl);
      }
      enterUnavailable("failed to start bounded worker: " + String(spawnErr));
    }
  }

  function startReplay(options) {
    startReaderOperation({ action: "baseline" }, options);
  }

  function filterGroup(groupName, options) {
    const targetGroup = groupName || (cachedFilterableGroups[0] || "g1");
    const exclude = {};
    exclude.group = String(targetGroup);
    startReaderOperation(
      {
        action: "filterResultRows",
        scenarioId: "filter-hide-" + String(targetGroup),
        excludeFieldEquals: exclude,
        retractEvidenceRefs: []
      },
      options
    );
  }

  function retractPrimarySource(options) {
    const explicitTargets = options && Array.isArray(options.targets) ? options.targets : null;
    const targets =
      explicitTargets && explicitTargets.length > 0
        ? explicitTargets
        : cachedRetractableTargets.length > 0
          ? [
              {
                factId: cachedRetractableTargets[0].factId,
                run: cachedRetractableTargets[0].run,
                seq: cachedRetractableTargets[0].seq
              }
            ]
          : [
              {
                factId: "r1",
                run: "run-a",
                seq: "2"
              }
            ];
    startReaderOperation(
      {
        action: "retractSourceAssertion",
        scenarioId: (options && options.scenarioId) || "retract-source-assertion",
        targets: targets
      },
      options
    );
  }

  function scanJsonStringEnd(src, startIdx) {
    let i = startIdx + 1;
    while (i < src.length) {
      const ch = src.charCodeAt(i);
      if (ch === 0x22) {
        return i + 1;
      }
      if (ch === 0x5c) {
        i += 2;
        continue;
      }
      i += 1;
    }
    throw new Error("unterminated JSON string");
  }

  function assertNoDuplicateJsonKeys(rawText) {
    const src = String(rawText);
    const MAX_JSON_DEPTH = 64;
    let pos = 0;

    function skipWs() {
      while (pos < src.length) {
        const ch = src.charCodeAt(pos);
        if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
          pos += 1;
        } else {
          break;
        }
      }
    }

    function parseStringToken() {
      if (pos >= src.length || src.charCodeAt(pos) !== 0x22) {
        throw new Error("expected JSON string");
      }
      const end = scanJsonStringEnd(src, pos);
      const decoded = JSON.parse(src.slice(pos, end));
      pos = end;
      return decoded;
    }

    function parseValue(depth) {
      if (depth > MAX_JSON_DEPTH) {
        throw new Error("JSON nesting depth exceeded");
      }
      skipWs();
      if (pos >= src.length) {
        throw new Error("unexpected end of JSON input");
      }
      const ch = src.charCodeAt(pos);
      if (ch === 0x7b) {
        parseObject(depth + 1);
        return;
      }
      if (ch === 0x5b) {
        parseArray(depth + 1);
        return;
      }
      if (ch === 0x22) {
        parseStringToken();
        return;
      }
      const start = pos;
      while (pos < src.length) {
        const c = src.charCodeAt(pos);
        if (
          c === 0x20 ||
          c === 0x09 ||
          c === 0x0a ||
          c === 0x0d ||
          c === 0x2c ||
          c === 0x5d ||
          c === 0x7d
        ) {
          break;
        }
        pos += 1;
      }
      if (pos === start) {
        throw new Error("invalid JSON token");
      }
      JSON.parse(src.slice(start, pos));
    }

    function parseObject(depth) {
      pos += 1;
      skipWs();
      const seen = Object.create(null);
      if (pos < src.length && src.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return;
      }
      while (true) {
        skipWs();
        const key = parseStringToken();
        if (seen[key] === true) {
          throw new Error("duplicate JSON object key: " + key);
        }
        seen[key] = true;
        skipWs();
        if (pos >= src.length || src.charCodeAt(pos) !== 0x3a) {
          throw new Error("expected ':' after JSON object key");
        }
        pos += 1;
        parseValue(depth);
        skipWs();
        if (pos < src.length && src.charCodeAt(pos) === 0x2c) {
          pos += 1;
          continue;
        }
        if (pos < src.length && src.charCodeAt(pos) === 0x7d) {
          pos += 1;
          return;
        }
        throw new Error("invalid JSON object syntax");
      }
    }

    function parseArray(depth) {
      pos += 1;
      skipWs();
      if (pos < src.length && src.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return;
      }
      while (true) {
        parseValue(depth);
        skipWs();
        if (pos < src.length && src.charCodeAt(pos) === 0x2c) {
          pos += 1;
          continue;
        }
        if (pos < src.length && src.charCodeAt(pos) === 0x5d) {
          pos += 1;
          return;
        }
        throw new Error("invalid JSON array syntax");
      }
    }

    skipWs();
    parseValue(0);
    skipWs();
    if (pos !== src.length) {
      throw new Error("trailing JSON characters");
    }
  }

  function askQuestion(sqlText, options) {
    const opts = options || {};
    let parameters = opts.parameters && typeof opts.parameters === "object" ? opts.parameters : null;
    if (parameters === null && questionParamsInput && questionParamsInput.value.trim().length > 0) {
      try {
        assertNoDuplicateJsonKeys(questionParamsInput.value);
        const parsed = JSON.parse(questionParamsInput.value);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("typed parameters must be a JSON object");
        }
        parameters = parsed;
      } catch (_err) {
        activeRunId += 1;
        cleanupActiveWorker(false);
        lastResult = null;
        lastError = "invalid typed parameters JSON";
        setHypotheticalPresentation(false, null, null);
        updateFactsOnReset("Rejected", "New SQL question");
        setStatus(
          "rejected",
          "Question rejected · invalid typed parameters JSON",
          "Question rejected · invalid typed parameters JSON",
          false
        );
        return;
      }
    }
    const preview =
      typeof opts.preview === "boolean"
        ? opts.preview
        : Boolean(questionPreviewInput && questionPreviewInput.checked);
    const factSelector = Array.isArray(opts.factSelector) ? opts.factSelector.map(String) : [];

    if (parameters !== null || preview || factSelector.length > 0) {
      startReaderOperation(
        {
          action: "askPortableQuestion",
          sql: String(sqlText || ""),
          parameters: parameters || {},
          preview: preview,
          factSelector: factSelector
        },
        opts
      );
      return;
    }

    startReaderOperation(
      {
        action: "askQuestion",
        sql: String(sqlText || "")
      },
      opts
    );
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
  if (btnFilterG1) {
    btnFilterG1.addEventListener("click", function onFilterClick() {
      filterGroup("g1");
    });
  }
  if (btnRetractSource) {
    btnRetractSource.addEventListener("click", function onRetractClick() {
      retractPrimarySource();
    });
  }
  if (btnReset) {
    btnReset.addEventListener("click", function onResetClick() {
      startReplay();
    });
  }
  if (questionForm) {
    questionForm.addEventListener("submit", function onQuestionSubmit(ev) {
      ev.preventDefault();
      askQuestion(questionInput ? questionInput.value : "");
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
    get activeOperationKind() {
      return currentOperationKind;
    },
    get activeOperationLabel() {
      return currentOperationLabel;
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
    get announcementLog() {
      return announcementLog.slice();
    },
    get questionHistory() {
      return questionHistory.slice();
    },
    get staleResponsesDropped() {
      return staleResponsesDropped;
    },
    replay: function replay(opts) {
      startReplay(opts);
    },
    resetBaseline: function resetBaseline(opts) {
      startReplay(opts);
    },
    filterGroup: function filterGroupApi(groupName, opts) {
      filterGroup(groupName, opts);
    },
    retractSource: function retractSourceApi(opts) {
      retractPrimarySource(opts);
    },
    askQuestion: function askQuestionApi(sqlText, opts) {
      askQuestion(sqlText, opts);
    },
    runOperation: function runOperationApi(actionReq, opts) {
      startReaderOperation(actionReq, opts);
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
