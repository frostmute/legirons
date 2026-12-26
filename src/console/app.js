(() => {
  "use strict";

  const POLL_INTERVAL_MS = 750;
  const TICK_INTERVAL_MS = 1000;
  const REQUEST_TIMEOUT_MS = 5000;
  const MAX_ACTIVITY_ROWS = 100;
  const TERMINAL_STATUSES = new Set(["kill_requested", "exited"]);
  const ACTIVE_STATUSES = new Set(["starting", "running"]);
  const APPROVAL_ID_PATTERN = /^[A-Za-z0-9._:-]{1,200}$/;

  const bearerToken = (() => {
    const fragment = window.location.hash;
    window.history.replaceState(null, document.title, `${window.location.pathname}${window.location.search}`);
    const parameters = new URLSearchParams(fragment.startsWith("#") ? fragment.slice(1) : fragment);
    const token = parameters.get("token");
    return token && token.length > 0 ? token : null;
  })();

  const elements = {
    connection: document.getElementById("connection"),
    connectionLabel: document.getElementById("connection-label"),
    runStatus: document.getElementById("run-status"),
    runCommand: document.getElementById("run-command"),
    runPid: document.getElementById("run-pid"),
    runElapsed: document.getElementById("run-elapsed"),
    auditHealth: document.getElementById("audit-health"),
    runCwd: document.getElementById("run-cwd"),
    runId: document.getElementById("run-id"),
    manifest: document.getElementById("manifest"),
    activity: document.getElementById("activity"),
    activityCount: document.getElementById("activity-count"),
    approvalPanel: document.getElementById("approval-panel"),
    approvalTtl: document.getElementById("approval-ttl"),
    approvalState: document.getElementById("approval-state"),
    approvalEmpty: document.getElementById("approval-empty"),
    approvalRequest: document.getElementById("approval-request"),
    approvalArgv: document.getElementById("approval-argv"),
    approvalArgvLabel: document.getElementById("approval-argv-label"),
    approvalCwd: document.getElementById("approval-cwd"),
    approvalCwdLabel: document.getElementById("approval-cwd-label"),
    approvalRule: document.getElementById("approval-rule"),
    approvalReason: document.getElementById("approval-reason"),
    approvalId: document.getElementById("approval-id"),
    approveButton: document.getElementById("approve-button"),
    denyButton: document.getElementById("deny-button"),
    killButton: document.getElementById("kill-button"),
    notice: document.getElementById("notice"),
  };

  let latestState = null;
  let displayedApprovalId = null;
  let submittedApprovalId = null;
  let controlsTrusted = false;
  let submittedKillRunId = null;
  let gateClosedBy410 = false;
  let requestInFlight = false;
  let mutationNoticeSticky = false;
  let stopped = false;

  function text(value, fallback = "Unavailable") {
    if (typeof value === "string" && value.length > 0) {
      return value;
    }
    if (typeof value === "number" && Number.isFinite(value)) {
      return String(value);
    }
    return fallback;
  }

  function createElement(tagName, className, content) {
    const node = document.createElement(tagName);
    if (className) {
      node.className = className;
    }
    if (content !== undefined) {
      node.textContent = content;
    }
    return node;
  }

  function setConnection(kind, label) {
    elements.connection.className = `connection connection--${kind}`;
    elements.connectionLabel.textContent = label;
  }

  function setNotice(message, tone) {
    elements.notice.textContent = message;
    if (tone) {
      elements.notice.dataset.tone = tone;
    } else {
      elements.notice.removeAttribute("data-tone");
    }
  }

  function normalizeStatus(status) {
    if (typeof status === "string") {
      return { kind: status, exitCode: null };
    }
    if (status && typeof status === "object") {
      const exitCode = Number.isInteger(status.exit_code) ? status.exit_code : null;
      return { kind: text(status.kind, "unknown"), exitCode };
    }
    return { kind: "unknown", exitCode: null };
  }

  function statusLabel(status) {
    const label = status.kind.replaceAll("_", " ").toUpperCase();
    return status.exitCode === null ? label : `${label} · EXIT ${status.exitCode}`;
  }

  function isRunActive(state) {
    if (!state) {
      return false;
    }
    const status = normalizeStatus(state.status);
    return ACTIVE_STATUSES.has(status.kind.toLowerCase()) && !TERMINAL_STATUSES.has(status.kind.toLowerCase());
  }

  function formatCommand(command, args) {
    const exact = [];
    if (typeof command === "string") {
      exact.push(command);
    }
    if (Array.isArray(args)) {
      for (const argument of args) {
        exact.push(typeof argument === "string" ? argument : String(argument));
      }
    }
    return exact.length > 0 ? JSON.stringify(exact) : "Unavailable";
  }

  function formatElapsed(startedAt) {
    if (typeof startedAt !== "string") {
      return "—";
    }
    const start = Date.parse(startedAt);
    if (!Number.isFinite(start)) {
      return "—";
    }
    const elapsedSeconds = Math.max(0, Math.floor((Date.now() - start) / 1000));
    const hours = Math.floor(elapsedSeconds / 3600);
    const minutes = Math.floor((elapsedSeconds % 3600) / 60);
    const seconds = elapsedSeconds % 60;
    if (hours > 0) {
      return `${hours}h ${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s`;
    }
    return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  }

  function updateTtlBadge() {
    const closed = gateClosedBy410 || (latestState && !isRunActive(latestState));
    if (closed) {
      elements.approvalTtl.textContent = gateClosedBy410 ? "GATE CLOSED (410)" : "GATE CLOSED";
      elements.approvalTtl.className = "ttl-pill tabular is-closed";
      return;
    }

    const pending = latestState && latestState.pending_approval && typeof latestState.pending_approval === "object"
      ? latestState.pending_approval
      : null;
    if (!pending || typeof pending.expires_at !== "string") {
      elements.approvalTtl.textContent = "IDLE";
      elements.approvalTtl.className = "ttl-pill tabular";
      return;
    }

    const expiresMs = Date.parse(pending.expires_at);
    if (!Number.isFinite(expiresMs)) {
      elements.approvalTtl.textContent = "PENDING";
      elements.approvalTtl.className = "ttl-pill tabular is-pending";
      return;
    }

    const remaining = Math.max(0, Math.ceil((expiresMs - Date.now()) / 1000));
    if (remaining === 0) {
      elements.approvalTtl.textContent = "EXPIRED";
      elements.approvalTtl.className = "ttl-pill tabular is-urgent";
      return;
    }
    const minutes = String(Math.floor(remaining / 60)).padStart(2, "0");
    const seconds = String(remaining % 60).padStart(2, "0");
    elements.approvalTtl.textContent = `TTL ${minutes}:${seconds}`;
    elements.approvalTtl.className = remaining <= 60 ? "ttl-pill tabular is-urgent" : "ttl-pill tabular is-pending";
  }

  function renderRun(state) {
    const status = normalizeStatus(state.status);
    const statusKind = status.kind.toLowerCase();
    elements.runStatus.textContent = statusLabel(status);
    elements.runStatus.dataset.kind = statusKind;
    elements.runCommand.textContent = formatCommand(state.command, state.args);
    elements.runPid.textContent = text(state.pid, "—");
    elements.runElapsed.textContent = formatElapsed(state.started_at);
    const auditHealth = state.audit_health;
    elements.auditHealth.textContent = auditHealth === "healthy"
      ? "Healthy (sync_data)"
      : auditHealth === "failed"
        ? "Failed — audit recording unavailable"
        : "Unknown";
    elements.auditHealth.dataset.health = auditHealth === "healthy" || auditHealth === "failed" ? auditHealth : "unknown";
    elements.runCwd.textContent = text(state.cwd);
    elements.runId.textContent = text(state.run_id);
  }

  const manifestOrder = [
    ["process_lifecycle", "Process lifecycle", true],
    ["process_group_cleanup", "Process-group cleanup", true],
    ["credential_broker", "Credential broker", false],
    ["git", "Git mediation", true],
    ["mcp_http_proxy", "MCP HTTP proxy", false],
    ["audit", "Audit log", true],
  ];

  function renderManifest(manifest) {
    const fragmentNode = document.createDocumentFragment();
    const source = manifest && typeof manifest === "object" ? manifest : {};

    for (const [key, label, alwaysShow] of manifestOrder) {
      const capability = source[key] && typeof source[key] === "object" ? source[key] : null;
      if (!capability && !alwaysShow) {
        continue;
      }
      const cap = capability || {};
      const rawLevel = text(cap.level, "unknown");
      const normalizedLevel = rawLevel.toLowerCase();
      const styleLevel = ["observe", "cooperative", "enforced"].includes(normalizedLevel)
        ? normalizedLevel
        : "unknown";
      const item = createElement("article", `manifest-item manifest-item--${styleLevel}`);
      const head = createElement("div", "manifest-item__head");
      head.append(
        createElement("h3", "manifest-item__name", label),
        createElement("span", "manifest-item__level", rawLevel.toUpperCase()),
      );
      const mechanism = createElement("p", "manifest-item__mechanism", text(cap.mechanism));
      const scope = createElement("p", "manifest-item__scope", text(cap.scope));
      const explanation = normalizedLevel === "enforced"
        ? "LegIrons applies this boundary to the stated scope."
        : normalizedLevel === "cooperative"
          ? "Requests through this managed path are checked; alternate paths may bypass it."
          : "LegIrons records this activity but does not block it.";
      item.append(head, createElement("p", "manifest-item__meaning", explanation), mechanism, scope);
      fragmentNode.append(item);
    }

    elements.manifest.replaceChildren(fragmentNode);
  }

  function formatTimestamp(value) {
    if (typeof value !== "string") {
      return "—";
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return value;
    }
    return new Intl.DateTimeFormat(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(date);
  }

  function eventTypeTone(eventType) {
    if (eventType === "tool.allow" || eventType === "approval.approved") {
      return "activity-row__type--enforced";
    }
    if (eventType.startsWith("approval.") && eventType !== "approval.killed") {
      return "activity-row__type--amber";
    }
    if (eventType === "tool.deny" || eventType === "approval.killed" || eventType === "run.kill_requested") {
      return "activity-row__type--danger";
    }
    return "";
  }

  function renderActivity(activity) {
    const rows = Array.isArray(activity) ? activity.slice(-MAX_ACTIVITY_ROWS).reverse() : [];
    const fragmentNode = document.createDocumentFragment();

    if (rows.length === 0) {
      fragmentNode.append(createElement("li", "empty-state", "No activity received yet."));
    } else {
      for (const rowValue of rows) {
        const row = rowValue && typeof rowValue === "object" ? rowValue : {};
        const item = createElement("li", "activity-row");
        const time = createElement("time", "activity-row__time tabular", formatTimestamp(row.ts));
        if (typeof row.ts === "string") {
          time.dateTime = row.ts;
        }
        const sequence = row.seq === undefined ? "" : `#${text(row.seq, "?")}`;
        time.prepend(createElement("span", "activity-row__sequence", sequence ? `${sequence} ` : ""));
        const rawType = text(row.type, "unknown");
        const toneClass = eventTypeTone(rawType);
        const type = createElement("span", toneClass ? `activity-row__type ${toneClass}` : "activity-row__type", rawType);
        const summary = createElement("span", "activity-row__summary", text(row.summary, "—"));
        const outcomeText = text(row.outcome, "—");
        const outcome = createElement("span", "activity-row__outcome", outcomeText);
        outcome.dataset.outcome = outcomeText.toLowerCase();
        item.append(time, type, summary, outcome);
        fragmentNode.append(item);
      }
    }

    elements.activity.replaceChildren(fragmentNode);
    const boundedNote = Array.isArray(activity) && activity.length > MAX_ACTIVITY_ROWS ? " · latest 100" : "";
    elements.activityCount.textContent = `${rows.length} ${rows.length === 1 ? "event" : "events"}${boundedNote}`;
  }

  function setApprovalControlsEnabled(enabled) {
    elements.approveButton.disabled = !enabled;
    elements.denyButton.disabled = !enabled;
  }

  function renderApproval(pendingApproval) {
    const pending = pendingApproval && typeof pendingApproval === "object" ? pendingApproval : null;
    const closed = gateClosedBy410 || (latestState && !isRunActive(latestState));
    displayedApprovalId = pending && typeof pending.approval_id === "string" ? pending.approval_id : null;

    if (submittedApprovalId && submittedApprovalId !== displayedApprovalId) {
      submittedApprovalId = null;
    }

    elements.approvalPanel.classList.toggle("is-pending", Boolean(pending && displayedApprovalId && !closed));
    elements.approvalPanel.classList.toggle("is-closed", Boolean(closed));

    if (!pending || !displayedApprovalId) {
      elements.approvalEmpty.hidden = false;
      elements.approvalRequest.hidden = true;
      elements.approvalState.textContent = closed ? "Closed" : "None pending";
      setApprovalControlsEnabled(false);
      updateTtlBadge();
      return;
    }

    elements.approvalEmpty.hidden = true;
    elements.approvalRequest.hidden = false;
    elements.approvalState.textContent = closed
      ? "Closed"
      : submittedApprovalId === displayedApprovalId
        ? "Decision submitted"
        : "Pending";
    const target = pending.target;
    if (target && target.type === "mcp_tool_call") {
      elements.approvalArgvLabel.textContent = "MCP tool and redacted arguments";
      elements.approvalCwdLabel.textContent = "Argument digest";
      elements.approvalArgv.textContent = `mcp:${text(target.server)}::${text(target.tool_name)}\n${text(target.canonical_args, "{}")}`;
      elements.approvalCwd.textContent = `SHA-256: ${text(target.args_sha256)}`;
    } else {
      elements.approvalArgvLabel.textContent = "Exact argv";
      elements.approvalCwdLabel.textContent = "Working directory";
      elements.approvalArgv.textContent = Array.isArray(pending.argv) ? JSON.stringify(pending.argv) : "Unavailable";
      elements.approvalCwd.textContent = text(pending.cwd);
    }
    elements.approvalRule.textContent = text(pending.rule_id);
    elements.approvalReason.textContent = text(pending.reason, "No reason supplied");
    elements.approvalId.textContent = displayedApprovalId;

    const controlsCurrent = bearerToken && controlsTrusted && !closed && !requestInFlight && submittedApprovalId !== displayedApprovalId;
    setApprovalControlsEnabled(Boolean(controlsCurrent));
    updateTtlBadge();
  }

  function renderState(state) {
    if (latestState && latestState.run_id !== state.run_id) {
      submittedApprovalId = null;
      submittedKillRunId = null;
      gateClosedBy410 = false;
    }
    latestState = state;
    renderRun(state);
    renderManifest(state.enforcement_manifest);
    renderActivity(state.activity);
    renderApproval(state.pending_approval);

    const active = isRunActive(state);
    elements.killButton.disabled = !controlsTrusted || !active || gateClosedBy410 || submittedKillRunId === state.run_id || requestInFlight || !bearerToken;
  }

  function authenticatedHeaders() {
    return {
      Accept: "application/json",
      Authorization: `Bearer ${bearerToken}`,
      "Content-Type": "application/json",
    };
  }

  async function fetchWithTimeout(resource, options) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      return await fetch(resource, { ...options, signal: controller.signal, cache: "no-store" });
    } finally {
      window.clearTimeout(timer);
    }
  }

  function describeHttpStatus(status, action) {
    if (status === 202) {
      return { message: `${action} accepted; waiting for authoritative state.`, tone: "success", connection: "live" };
    }
    if (status === 409) {
      return { message: `${action} conflicted with newer state. Controls are stale; refreshing.`, tone: "warning", connection: "live" };
    }
    if (status === 410) {
      gateClosedBy410 = true;
      return { message: `${action} is closed (HTTP 410) or the run has ended.`, tone: "warning", connection: "live" };
    }
    if (status === 401 || status === 403) {
      return { message: "Authorization failed. Open a newly issued console URL.", tone: "error", connection: "auth" };
    }
    return { message: `${action} failed with HTTP ${status}; refreshing state.`, tone: "error", connection: "offline" };
  }

  function applyHttpNotice(status, action, sticky = false) {
    const description = describeHttpStatus(status, action);
    mutationNoticeSticky = sticky;
    setNotice(description.message, description.tone);
    setConnection(description.connection, description.connection === "auth" ? "Auth failed" : description.connection === "offline" ? "Server error" : "Live");
    updateTtlBadge();
  }

  async function refreshState(silent) {
    if (!bearerToken) {
      stopped = true;
      setConnection("auth", "Token required");
      setNotice("Missing #token= access fragment. No API request was sent.", "error");
      setApprovalControlsEnabled(false);
      elements.killButton.disabled = true;
      return;
    }
    if (requestInFlight) {
      return;
    }

    requestInFlight = true;
    controlsTrusted = false;
    setApprovalControlsEnabled(false);
    elements.killButton.disabled = true;
    try {
      const response = await fetchWithTimeout("/api/v1/state", {
        method: "GET",
        headers: authenticatedHeaders(),
      });
      if (!response.ok) {
        applyHttpNotice(response.status, "State request");
        return;
      }
      const state = await response.json();
      if (!state || typeof state !== "object") {
        throw new TypeError("State response was not a JSON object");
      }
      controlsTrusted = true;
      renderState(state);
      setConnection("live", "Live");
      if (!silent) {
        mutationNoticeSticky = false;
        setNotice("Authoritative state refreshed.", "success");
      } else if (mutationNoticeSticky) {
        mutationNoticeSticky = false;
      } else if (!submittedApprovalId && !submittedKillRunId) {
        setNotice(isRunActive(state) ? "Live state synchronized." : "Run has exited. Controls are closed.");
      }
    } catch (error) {
      setConnection("offline", "Offline");
      setNotice(error instanceof DOMException && error.name === "AbortError"
        ? "State request timed out. Controls are disabled until contact resumes."
        : "Console is offline. Controls are disabled until contact resumes.", "error");
    } finally {
      requestInFlight = false;
      if (latestState && controlsTrusted) {
        renderApproval(latestState.pending_approval);
        const active = isRunActive(latestState);
        elements.killButton.disabled = !active || gateClosedBy410 || submittedKillRunId === latestState.run_id || !bearerToken;
      }
    }
  }

  function approvalEndpoint(approvalId, decision) {
    if (!APPROVAL_ID_PATTERN.test(approvalId)) {
      throw new TypeError("Approval ID is not safe for an API path");
    }
    if (decision !== "approve" && decision !== "deny") {
      throw new TypeError("Unsupported approval decision");
    }
    return `/api/v1/approvals/${encodeURIComponent(approvalId)}/${decision}`;
  }

  async function submitApproval(decision) {
    const approvalId = displayedApprovalId;
    if (!bearerToken || !approvalId || requestInFlight || submittedApprovalId === approvalId) {
      setNotice("Approval control is stale or unavailable; refreshing state.", "warning");
      await refreshState(true);
      return;
    }

    requestInFlight = true;
    controlsTrusted = false;
    submittedApprovalId = approvalId;
    setApprovalControlsEnabled(false);
    elements.killButton.disabled = true;
    const actionLabel = decision === "approve" ? "Approve once" : "Deny";
    try {
      const response = await fetchWithTimeout(approvalEndpoint(approvalId, decision), {
        method: "POST",
        headers: authenticatedHeaders(),
        body: "{}",
      });
      applyHttpNotice(response.status, actionLabel, true);
      if (![202, 409, 410].includes(response.status)) {
        submittedApprovalId = null;
      }
    } catch (_error) {
      submittedApprovalId = null;
      setConnection("offline", "Offline");
      setNotice(`${actionLabel} was not confirmed. No authority is assumed; refreshing.`, "error");
      mutationNoticeSticky = true;
    } finally {
      requestInFlight = false;
      await refreshState(true);
    }
  }

  async function submitKill() {
    const runId = latestState && typeof latestState.run_id === "string" ? latestState.run_id : null;
    if (!bearerToken || !runId || requestInFlight || !isRunActive(latestState) || submittedKillRunId === runId) {
      setNotice("Kill control is stale or unavailable; refreshing state.", "warning");
      await refreshState(true);
      return;
    }

    requestInFlight = true;
    controlsTrusted = false;
    submittedKillRunId = runId;
    elements.killButton.disabled = true;
    setApprovalControlsEnabled(false);
    try {
      const response = await fetchWithTimeout("/api/v1/run/kill", {
        method: "POST",
        headers: authenticatedHeaders(),
        body: "{}",
      });
      applyHttpNotice(response.status, "Kill run", true);
      if (![202, 409, 410].includes(response.status)) {
        submittedKillRunId = null;
      }
    } catch (_error) {
      submittedKillRunId = null;
      setConnection("offline", "Offline");
      setNotice("Kill was not confirmed. No state transition is assumed; refreshing.", "error");
      mutationNoticeSticky = true;
    } finally {
      requestInFlight = false;
      await refreshState(true);
    }
  }

  elements.approveButton.addEventListener("click", () => {
    void submitApproval("approve");
  });
  elements.denyButton.addEventListener("click", () => {
    void submitApproval("deny");
  });
  elements.killButton.addEventListener("click", () => {
    void submitKill();
  });

  window.setInterval(() => {
    if (latestState && isRunActive(latestState)) {
      elements.runElapsed.textContent = formatElapsed(latestState.started_at);
    }
    updateTtlBadge();
  }, TICK_INTERVAL_MS);

  async function poll() {
    await refreshState(true);
    if (!stopped) {
      window.setTimeout(poll, POLL_INTERVAL_MS);
    }
  }

  void poll();
})();
