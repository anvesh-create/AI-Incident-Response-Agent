const state = {
  incidents: [], currentId: null, current: null, recalled: [], pendingOutcome: null,
  incidentsLoaded: false, incidentsLoading: null, incidentsError: "", activeView: "dashboard",
  memoryFilter: "all", health: null, configuration: null, configurationError: "",
};
let accessToken = "";
let accessTokenPromise = null;
let resolveAccessToken = null;
let publicDemoMode = null;
let healthRequest = null;

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const escapeHTML = (value = "") => String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
const shortId = id => String(id || "").slice(0, 8).toUpperCase();
const formatDate = value => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
};

function requestAccessToken(message = "") {
  if (accessToken) return Promise.resolve(accessToken);
  if (!accessTokenPromise) {
    accessTokenPromise = new Promise(resolve => { resolveAccessToken = resolve; });
    $("#access-error").textContent = message;
    $("#access-error").hidden = !message;
    $("#access-token").value = "";
    $("#access-dialog").showModal();
    $("#access-token").focus();
  }
  return accessTokenPromise;
}

function getHealth() {
  if (!healthRequest) {
    healthRequest = fetch("/api/health", { cache: "no-store" }).then(async response => {
      if (!response.ok) throw new Error(`Health request failed (${response.status})`);
      return response.json();
    }).then(data => {
      state.health = data;
      if (typeof data.public_demo_mode === "boolean") publicDemoMode = data.public_demo_mode;
      return data;
    }).catch(error => { healthRequest = null; throw error; });
  }
  return healthRequest;
}

async function isPublicDemoMode() {
  if (publicDemoMode !== null) return publicDemoMode;
  try {
    const health = await getHealth();
    publicDemoMode = health.public_demo_mode === true;
  } catch {
    publicDemoMode = false;
  }
  return publicDemoMode;
}

async function api(path, options = {}, mayRetryAuth = true) {
  const needsToken = path.startsWith("/api/") && path !== "/api/health" && !(await isPublicDemoMode());
  const token = needsToken ? await requestAccessToken() : "";
  const response = await fetch(path, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(needsToken ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {}),
    },
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && needsToken && mayRetryAuth) {
    accessToken = "";
    await requestAccessToken("That token was not accepted. Try again.");
    return api(path, options, false);
  }
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
  return data;
}

$("#access-form").addEventListener("submit", event => {
  event.preventDefault();
  accessToken = $("#access-token").value;
  const resolve = resolveAccessToken;
  resolveAccessToken = null;
  accessTokenPromise = null;
  $("#access-dialog").close();
  if (resolve) resolve(accessToken);
});
$("#access-dialog").addEventListener("cancel", event => event.preventDefault());

function notify(message, success = false) {
  const el = $("#notice");
  el.textContent = message;
  el.classList.toggle("success", success);
  el.hidden = false;
  window.clearTimeout(notify.timer);
  notify.timer = window.setTimeout(() => { el.hidden = true; }, 8000);
}

const viewNames = {
  dashboard: "Dashboard", incidents: "Incidents", new: "New Analysis", detail: "Incident detail",
  memory: "Hindsight Memory Center", patterns: "Patterns & Reflection", configuration: "Configuration",
};

function showView(name, { focus = false } = {}) {
  if (!viewNames[name]) return;
  state.activeView = name;
  $$(".view").forEach(view => {
    const active = view.id === `view-${name}`;
    view.classList.toggle("active", active);
    view.hidden = !active;
  });
  const navView = name === "detail" ? "incidents" : name;
  $$(".nav-item, .mobile-nav-item").forEach(button => {
    const active = button.dataset.view === navView;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  const moreButton = $("#mobile-more-button");
  const moreActive = ["memory", "patterns", "configuration"].includes(name);
  moreButton.classList.toggle("active", moreActive);
  if (moreActive) moreButton.setAttribute("aria-current", "page"); else moreButton.removeAttribute("aria-current");
  $$(".more-nav-item").forEach(button => {
    const active = button.dataset.view === name;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  $("#breadcrumb-current").textContent = viewNames[name];
  $("#notice").hidden = true;
  if ($("#mobile-more-dialog").open) $("#mobile-more-dialog").close();
  if (name === "dashboard") renderDashboard();
  if (name === "incidents") renderIncidents();
  if (name === "memory") renderMemoryCenter();
  if (name === "configuration") renderConfiguration();
  if (focus) $("#main-content").focus({ preventScroll: true });
}

function statusBadge(status) {
  const normalized = ["resolved", "unresolved", "investigating"].includes(status) ? status : "investigating";
  const label = normalized === "resolved" ? "Resolved" : normalized === "unresolved" ? "Unresolved" : "Investigating";
  return `<span class="badge ${normalized}">${label}</span>`;
}

function incidentStatus(item) { return item.status || "investigating"; }

function filteredIncidents() {
  const query = $("#incident-search").value.trim().toLowerCase();
  const status = $("#incident-status-filter").value;
  return state.incidents.filter(item => {
    const searchMatch = [item.service, item.provider, item.deployment, item.commit_sha, item.status, item.analysis?.summary, item.analysis?.causes?.[0]?.title].join(" ").toLowerCase().includes(query);
    return searchMatch && (status === "all" || incidentStatus(item) === status);
  });
}

function openIncidentRowListeners(root) {
  $$(".incident-row", root).forEach(row => {
    row.addEventListener("click", () => openIncident(row.dataset.id));
    row.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openIncident(row.dataset.id); }
    });
  });
}

function renderIncidents() {
  const items = filteredIncidents();
  $("#incident-count").textContent = String(state.incidents.length);
  $("#incident-summary").textContent = `${items.length} of ${state.incidents.length} incident${state.incidents.length === 1 ? "" : "s"}`;
  const rows = $("#incident-rows");
  const cards = $("#incident-card-list");
  if (state.incidentsError && !state.incidents.length) {
    const message = escapeHTML(state.incidentsError);
    rows.innerHTML = `<tr><td colspan="5" class="empty-row">${message}</td></tr>`;
    cards.innerHTML = `<p class="empty-card">${message}</p>`;
    $("#incident-error").hidden = false;
    $("#incident-error").textContent = `Unable to load incidents: ${state.incidentsError}`;
    return;
  }
  $("#incident-error").hidden = !state.incidentsError;
  $("#incident-error").textContent = state.incidentsError ? `Refresh failed; showing the last loaded incident records. ${state.incidentsError}` : "";
  if (!items.length) {
    const query = $("#incident-search").value.trim();
    const status = $("#incident-status-filter").value;
    const emptyText = query || status !== "all" ? "No incidents match these filters." : "No incidents have been returned yet. Analyze deployment logs to start an investigation.";
    rows.innerHTML = `<tr><td colspan="5" class="empty-row">${emptyText}</td></tr>`;
    cards.innerHTML = `<p class="empty-card">${emptyText}</p>`;
    return;
  }
  rows.innerHTML = items.map(item => {
    const cause = item.analysis?.causes?.[0]?.title || item.analysis?.summary || "Analysis unavailable";
    const context = [item.deployment, item.commit_sha && `commit ${item.commit_sha}`].filter(Boolean).join(" · ");
    return `<tr class="incident-row" data-id="${escapeHTML(item.id)}" tabindex="0" role="button" aria-label="Open incident ${shortId(item.id)} for ${escapeHTML(item.service || "untitled service")}">
      <td><span class="incident-id">${escapeHTML(item.service || "Untitled service")}</span><span class="incident-meta">INC-${shortId(item.id)}${context ? ` · ${escapeHTML(context)}` : ""}</span></td>
      <td>${escapeHTML(item.provider || "—")}</td><td class="cause-cell">${escapeHTML(cause)}</td><td>${statusBadge(incidentStatus(item))}</td><td>${formatDate(item.updated_at || item.created_at)}</td>
    </tr>`;
  }).join("");
  cards.innerHTML = items.map(item => {
    const cause = item.analysis?.causes?.[0]?.title || item.analysis?.summary || "Analysis unavailable";
    const context = [item.deployment || "No deployment label", item.commit_sha && `commit ${item.commit_sha}`].filter(Boolean).join(" · ");
    return `<article class="incident-card incident-row" data-id="${escapeHTML(item.id)}" tabindex="0" role="button" aria-label="Open incident ${shortId(item.id)} for ${escapeHTML(item.service || "untitled service")}">
      <div class="incident-card-heading"><div><strong>${escapeHTML(item.service || "Untitled service")}</strong><span class="incident-meta">INC-${shortId(item.id)} · ${escapeHTML(context)}</span></div>${statusBadge(incidentStatus(item))}</div>
      <div class="incident-card-meta"><span><b>Provider</b> ${escapeHTML(item.provider || "—")}</span><span><b>Updated</b> ${formatDate(item.updated_at || item.created_at)}</span></div>
      <div class="incident-card-cause"><span>Likely cause</span><p>${escapeHTML(cause)}</p></div>
    </article>`;
  }).join("");
  openIncidentRowListeners(rows);
  openIncidentRowListeners(cards);
}

async function loadIncidents(force = false) {
  if (state.incidentsLoading) return state.incidentsLoading;
  if (state.incidentsLoaded && !force) return state.incidents;
  state.incidentsError = "";
  if (state.activeView === "incidents") renderIncidents();
  state.incidentsLoading = (async () => {
    try {
      state.incidents = await api("/api/incidents");
      state.incidentsLoaded = true;
      state.incidentsError = "";
    } catch (error) {
      state.incidentsError = error.message;
    } finally {
      state.incidentsLoading = null;
      renderIncidents();
      renderDashboard();
      renderMemoryCenter();
    }
    return state.incidents;
  })();
  return state.incidentsLoading;
}

function causeMarkup(cause) {
  const confidence = cause.confidence ? `<span class="confidence">${escapeHTML(cause.confidence)} confidence</span>` : "";
  const evidence = (cause.evidence || [])
    .filter(item => item.source === "current_log" || !item.source)
    .map(item => `<div class="evidence-line current-log-evidence"><span class="evidence-label">Submitted log · line ${escapeHTML(item.line || "?")}</span><code>${escapeHTML(item.excerpt || "")}</code></div>`).join("");
  return `<article class="cause-item"><div class="cause-title-row"><h3 class="cause-title">${escapeHTML(cause.title || "Likely cause")}</h3>${confidence}</div><p class="cause-explanation">${escapeHTML(cause.explanation || "")}</p>${evidence ? `<div class="evidence">${evidence}</div>` : "<span class='helper-text'>No supporting current-log excerpt was returned.</span>"}</article>`;
}

function recalledOutcome(memory) {
  const context = String(memory.context || "").trim().toLowerCase();
  const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
  const result = String(metadata.result || "").trim().toLowerCase();
  if (result === "failed" || context === "failed troubleshooting attempt") return "failed_attempt";
  if (context === "user-confirmed incident resolution" && String(metadata.status || "").toLowerCase() === "resolved" && String(metadata.confirmed_by_user || "").toLowerCase() === "true") return "confirmed_resolution";
  return "unverified";
}

function outcomeLabel(outcome) {
  if (outcome === "confirmed_resolution") return "Confirmed resolution";
  if (outcome === "failed_attempt") return "Failed attempt · not a fix";
  return "Unverified memory";
}

function memoryProvenance(memory) {
  const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
  const fields = [
    ["Hindsight memory ID", memory.id], ["Document ID", memory.document_id], ["Context", memory.context],
    ["Record type", memory.type], ["Incident ID", metadata.incident_id], ["Outcome status", metadata.status || metadata.result],
    ["User confirmed", metadata.confirmed_by_user],
  ].filter(([, value]) => value !== undefined && value !== null && value !== "");
  return fields.length ? `<details class="memory-provenance"><summary>Memory provenance</summary><dl>${fields.map(([label, value]) => `<div><dt>${escapeHTML(label)}</dt><dd><code>${escapeHTML(value)}</code></dd></div>`).join("")}</dl></details>` : "";
}

function deduplicateMemoriesForDisplay(memories) {
  const unique = new Map();
  let duplicateCount = 0;
  for (const memory of memories) {
    const outcome = recalledOutcome(memory);
    const textKey = String(memory.text || "").trim().toLowerCase().replace(/\s+/g, " ");
    const key = memory.document_id ? `document:${outcome}:${memory.document_id}` : memory.id ? `id:${outcome}:${memory.id}` : `text:${outcome}:${textKey || "unknown"}`;
    if (!unique.has(key)) unique.set(key, memory); else duplicateCount += 1;
  }
  return { memories: [...unique.values()], duplicateCount };
}

function recommendationMarkup(item, index) {
  const knownIds = new Set(state.recalled.map(memory => String(memory.id || "")));
  const refs = (item.memory_references || []).filter(memory => memory.id && knownIds.has(String(memory.id)));
  const memoryHTML = refs.map(memory => {
    const outcome = recalledOutcome(memory);
    return `<article class="recommendation-memory ${outcome}"><div class="recommendation-memory-heading"><span class="provenance-badge ${outcome}">${outcomeLabel(outcome)}</span></div><p>${escapeHTML(memory.text || "")}</p>${memoryProvenance(memory)}</article>`;
  }).join("");
  const sourceLabel = refs.length ? "Prior experience" : item.source === "general_suggestion" ? "General suggestion" : "Historical reference unavailable";
  const sourceClass = refs.length ? "prior" : item.source === "general_suggestion" ? "general" : "unavailable";
  return `<article class="recommendation"><span class="recommendation-number" aria-hidden="true">${index + 1}</span><div class="recommendation-content"><div class="recommendation-heading"><span class="provenance-badge ${sourceClass}">${sourceLabel}</span></div><strong>${escapeHTML(item.step || "Review the deployment output")}</strong>${item.rationale ? `<p class="recommendation-rationale">${escapeHTML(item.rationale)}</p>` : ""}${memoryHTML}</div></article>`;
}

function renderDetail(incident, recalled = []) {
  state.current = incident;
  state.currentId = incident.id;
  state.recalled = recalled;
  state.pendingOutcome = null;
  const analysis = incident.analysis || {};
  const causes = analysis.causes || [];
  const recommendations = analysis.recommendations || [];
  const attempts = incident.attempts || [];
  const { memories: uniqueMemories, duplicateCount } = deduplicateMemoriesForDisplay(recalled);
  const memories = uniqueMemories.length
    ? `<p class="memory-summary">${uniqueMemories.length} unique record${uniqueMemories.length === 1 ? "" : "s"}${duplicateCount ? ` · ${duplicateCount} duplicate result${duplicateCount === 1 ? "" : "s"} grouped` : ""}</p>${uniqueMemories.map(memory => {
      const outcome = recalledOutcome(memory);
      return `<article class="memory-item ${outcome}"><span class="provenance-badge ${outcome}">${outcomeLabel(outcome)}</span><p>${escapeHTML(memory.text || "")}</p>${memoryProvenance(memory)}</article>`;
    }).join("")}`
    : `<div class="memory-empty">${incident.id ? "Hindsight returned no relevant memories for this investigation." : "No memories were included."}</div>`;
  const attemptsHTML = attempts.length ? attempts.map(attempt => {
    const label = attempt.result === "failed" ? "Failed" : attempt.result === "helped" ? "Helped · not confirmed" : "Inconclusive";
    const tone = attempt.result === "failed" ? "failed_attempt" : attempt.result === "helped" ? "helped" : "inconclusive";
    return `<article class="attempt"><div><strong>${escapeHTML(attempt.description)}</strong>${attempt.notes ? `<small>${escapeHTML(attempt.notes)}</small>` : ""}</div><span class="provenance-badge ${tone}">${label}</span></article>`;
  }).join("") : `<p class="helper-text">No troubleshooting attempts recorded.</p>`;
  const memoryDiagnostics = analysis.memory_diagnostics || {};
  const memorySelection = Number.isInteger(memoryDiagnostics.selected_memory_candidate_count) ? `${memoryDiagnostics.selected_memory_candidate_count} eligible memories passed to analysis` : "Memory selection details unavailable";
  $("#incident-detail").innerHTML = `
    <button class="back-button" data-back><span aria-hidden="true">←</span> Back to incidents</button>
    <div class="detail-heading"><div><div class="eyebrow">INCIDENT ${shortId(incident.id)}</div><h1 id="detail-title">${escapeHTML(incident.service || "Deployment failure")}</h1><div class="detail-meta"><span>${escapeHTML(incident.provider || "CI provider not specified")}</span><span>${escapeHTML(incident.deployment || "Deployment not specified")}</span>${incident.commit_sha ? `<span>Commit ${escapeHTML(incident.commit_sha)}</span>` : ""}<span>Created ${formatDate(incident.created_at)}</span>${incident.secrets_redacted ? "<span>Secret-like values redacted</span>" : ""}</div></div>${statusBadge(incidentStatus(incident))}</div>
    <div class="detail-grid">
      <div class="detail-column">
        <section class="content-panel"><div class="content-panel-head"><h2>Root-cause analysis</h2><span class="section-source current-log">Current logs</span></div><div class="content-panel-body">${analysis.summary ? `<p class="analysis-summary">${escapeHTML(analysis.summary)}</p>` : ""}${causes.length ? causes.map(causeMarkup).join("") : `<p class="helper-text">No root-cause analysis is available. Review the incident status and analysis response.</p>`}${analysis.caveats?.length ? `<p class="analysis-caveat">${analysis.caveats.map(escapeHTML).join(" · ")}</p>` : ""}</div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Recommendations</h2><span class="section-source advisory">Advisory only · no production actions</span></div><div class="content-panel-body">${recommendations.length ? recommendations.map(recommendationMarkup).join("") : `<p class="helper-text">No troubleshooting recommendations were returned.</p>`}</div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Submitted logs</h2><span class="helper-text">Redacted before external requests</span></div><pre class="raw-log">${escapeHTML(incident.logs || "")}</pre></section>
      </div>
      <div class="detail-column">
        <section class="content-panel"><div class="content-panel-head"><h2>Related experience</h2><span class="memory-label"><span class="status-dot ${recalled.length ? "good" : ""}"></span> Returned by Recall · ${recalled.length}</span></div><div class="content-panel-body">${memories}<p class="memory-selection-note">${escapeHTML(memorySelection)}</p></div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Troubleshooting history</h2><span class="helper-text">Failed attempts stay distinct from fixes</span></div><div class="content-panel-body">${attemptsHTML}<form class="attempt-form" id="attempt-form"><label for="attempt-description">What did you try?</label><input id="attempt-description" name="description" required minlength="3" maxlength="2000" placeholder="Describe the troubleshooting step"><label for="attempt-result">Result</label><select id="attempt-result" name="result" aria-label="Attempt result"><option value="failed">Failed</option><option value="inconclusive">Inconclusive</option><option value="helped">Helped, not confirmed</option></select><label for="attempt-notes">Notes <span class="optional-label">Optional</span></label><textarea id="attempt-notes" name="notes" maxlength="4000" placeholder="What did you observe?"></textarea><button class="button" type="submit">Record attempt</button></form></div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Record outcome</h2></div><div class="content-panel-body"><form class="outcome-form" id="outcome-form"><p class="outcome-note">Only your final confirmation retains a resolution as a successful fix.</p><label for="outcome-text">Observed outcome</label><textarea id="outcome-text" name="outcome" required minlength="3" maxlength="4000" placeholder="Describe the fix and how you verified it"></textarea><div class="outcome-actions" id="outcome-actions"><button class="button button-primary" name="status" value="resolved" type="submit">Review resolution</button><button class="button" name="status" value="unresolved" type="submit">Mark unresolved</button></div><div class="resolution-review" id="resolution-review" hidden aria-live="polite"><h3>Confirm this resolution</h3><p>Review the outcome below. It will be retained as a user-confirmed resolution only after you select the final confirmation.</p><blockquote id="resolution-review-text"></blockquote><div class="review-actions"><button class="button" id="cancel-resolution" type="button">Back to edit</button><button class="button button-primary" id="confirm-resolution" type="button">Confirm and retain resolution</button></div></div></form></div></section>
      </div>
    </div>`;
  $("[data-back]").addEventListener("click", () => showView("incidents"));
  $("#attempt-form").addEventListener("submit", submitAttempt);
  $("#outcome-form").addEventListener("submit", submitOutcome);
  $("#confirm-resolution").addEventListener("click", confirmResolution);
  $("#cancel-resolution").addEventListener("click", cancelResolutionReview);
  showView("detail");
}

async function openIncident(id) {
  try {
    const incident = await api(`/api/incidents/${encodeURIComponent(id)}`);
    renderDetail(incident, incident.recalled_memories || []);
  } catch (error) { notify(error.message); }
}

async function submitAnalysis(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("#analyze-button");
  button.disabled = true;
  button.textContent = "Recalling & analyzing…";
  form.setAttribute("aria-busy", "true");
  try {
    const payload = Object.fromEntries(new FormData(form).entries());
    const result = await api("/api/incidents/analyze", { method: "POST", body: JSON.stringify(payload) });
    state.incidents = [result, ...state.incidents.filter(item => item.id !== result.id)].slice(0, 200);
    state.incidentsLoaded = true;
    renderIncidents(); renderDashboard(); renderMemoryCenter();
    renderDetail(result, result.recalled_memories || []);
    form.reset();
    $("#log-character-count").textContent = "0";
    notify(result.secrets_redacted ? "Analysis complete. Secret-like values were redacted before external requests." : "Analysis complete. Review the supporting log evidence before acting.", true);
  } catch (error) { notify(error.message); }
  finally { button.disabled = false; button.innerHTML = "<span aria-hidden=\"true\">⌕</span> Recall history &amp; analyze"; form.removeAttribute("aria-busy"); }
}

async function submitAttempt(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("button[type='submit']", form);
  const payload = Object.fromEntries(new FormData(form).entries());
  button.disabled = true;
  button.textContent = "Recording…";
  try {
    const result = await api(`/api/incidents/${encodeURIComponent(state.currentId)}/attempts`, { method: "POST", body: JSON.stringify(payload) });
    const incident = await api(`/api/incidents/${encodeURIComponent(state.currentId)}`);
    renderDetail(incident, incident.recalled_memories || state.recalled);
    await loadIncidents(true);
    notify(result.retained_in_hindsight ? "Failed troubleshooting attempt saved locally and retained in Hindsight." : "Attempt saved locally. This result was not retained as a failed attempt.", true);
  } catch (error) { notify(error.message); }
  finally { if (button.isConnected) { button.disabled = false; button.textContent = "Record attempt"; } }
}

async function submitOutcome(event) {
  event.preventDefault();
  const submitter = event.submitter;
  const outcome = $("#outcome-text").value.trim();
  if (submitter?.value === "resolved") {
    state.pendingOutcome = outcome;
    $("#outcome-text").readOnly = true;
    $("#outcome-actions").hidden = true;
    $("#resolution-review-text").textContent = outcome;
    $("#resolution-review").hidden = false;
    $("#confirm-resolution").focus();
    return;
  }
  await saveOutcome("unresolved", outcome);
}

function cancelResolutionReview() {
  state.pendingOutcome = null;
  $("#outcome-text").readOnly = false;
  $("#resolution-review").hidden = true;
  $("#outcome-actions").hidden = false;
  $("#outcome-text").focus();
}

async function confirmResolution() {
  if (!state.pendingOutcome) return;
  const button = $("#confirm-resolution");
  button.disabled = true;
  try { await saveOutcome("resolved", state.pendingOutcome); }
  finally { if (button.isConnected) button.disabled = false; }
}

async function saveOutcome(status, outcome) {
  try {
    const result = await api(`/api/incidents/${encodeURIComponent(state.currentId)}/outcome`, { method: "PATCH", body: JSON.stringify({ status, outcome }) });
    const incident = await api(`/api/incidents/${encodeURIComponent(state.currentId)}`);
    renderDetail(incident, incident.recalled_memories || state.recalled);
    await loadIncidents(true);
    notify(result.retained_in_hindsight ? "User-confirmed resolution retained in Hindsight." : "Unresolved outcome saved locally; it was not marked as a successful fix.", true);
  } catch (error) { notify(error.message); }
}

function recallEntries() {
  const unique = new Map();
  for (const incident of state.incidents) {
    const records = Array.isArray(incident.recalled_memories) ? incident.recalled_memories : [];
    for (const memory of records) {
      const outcome = recalledOutcome(memory);
      const normalizedText = String(memory.text || "").trim().toLowerCase().replace(/\s+/g, " ");
      const key = memory.document_id ? `document:${outcome}:${memory.document_id}` : memory.id ? `id:${outcome}:${memory.id}` : `text:${outcome}:${normalizedText || "unknown"}`;
      if (!unique.has(key)) unique.set(key, { memory, outcome, recallIncidentIds: [incident.id] });
      else if (incident.id && !unique.get(key).recallIncidentIds.includes(incident.id)) unique.get(key).recallIncidentIds.push(incident.id);
    }
  }
  return [...unique.values()];
}

function renderMemoryCenter() {
  const list = $("#memory-records");
  if (!list) return;
  if (state.incidentsError && !state.incidentsLoaded) {
    list.innerHTML = `<p class="empty-state">Recall history could not be loaded: ${escapeHTML(state.incidentsError)} <button class="text-button" type="button" data-retry-incidents>Retry incident request</button></p>`;
    $("#memory-error").hidden = true;
    return;
  }
  $("#memory-error").hidden = !state.incidentsError;
  $("#memory-error").textContent = state.incidentsError ? `Refresh failed; showing previously loaded recall history. ${state.incidentsError}` : "";
  const all = recallEntries();
  const counts = { all: all.length, confirmed_resolution: 0, failed_attempt: 0, unverified: 0 };
  all.forEach(entry => { counts[entry.outcome] += 1; });
  $("#memory-count-all").textContent = String(counts.all);
  $("#memory-count-confirmed").textContent = String(counts.confirmed_resolution);
  $("#memory-count-failed").textContent = String(counts.failed_attempt);
  $("#memory-count-unverified").textContent = String(counts.unverified);
  const query = $("#memory-search").value.trim().toLowerCase();
  const entries = all.filter(({ memory, outcome }) => {
    const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
    const matchesFilter = state.memoryFilter === "all" || outcome === state.memoryFilter;
    const haystack = [memory.text, memory.id, memory.context, memory.type, memory.document_id, JSON.stringify(metadata)].join(" ").toLowerCase();
    return matchesFilter && haystack.includes(query);
  });
  const sources = new Map(state.incidents.map(incident => [String(incident.id), incident]));
  if (!entries.length) {
    const allEmpty = all.length === 0;
    list.innerHTML = `<p class="empty-state">${allEmpty ? "No recall records are available in the incident results returned by the API." : "No recall records match this filter and search."}</p>`;
    return;
  }
  list.innerHTML = entries.map(({ memory, outcome, recallIncidentIds }) => {
    const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
    const relatedId = metadata.incident_id ? String(metadata.incident_id) : "";
    const sourceLinks = recallIncidentIds.map(id => {
      const source = sources.get(String(id));
      return source ? `<button type="button" data-open-incident="${escapeHTML(id)}">${escapeHTML(source.service || `INC-${shortId(id)}`)}</button>` : `INC-${shortId(id)}`;
    }).join(", ");
    return `<article class="memory-record ${outcome}"><div class="memory-record-head"><span class="provenance-badge ${outcome}">${outcomeLabel(outcome)}</span><span class="memory-record-source">Returned by Hindsight Recall</span></div><p class="memory-record-text">${escapeHTML(memory.text || "Memory text unavailable")}</p><div class="memory-record-meta">${relatedId ? `<span>Related incident: <button type="button" data-open-incident="${escapeHTML(relatedId)}">INC-${shortId(relatedId)}</button></span>` : ""}${memory.id ? `<span>Memory ID: <code>${escapeHTML(memory.id)}</code></span>` : ""}${sourceLinks ? `<span>Seen in recall for: ${sourceLinks}</span>` : ""}</div>${memoryProvenance(memory)}</article>`;
  }).join("");
  $$('[data-open-incident]', list).forEach(button => button.addEventListener("click", () => openIncident(button.dataset.openIncident)));
}

async function runReflect() {
  const button = $("#reflect-button");
  const resultEl = $("#reflect-result");
  const errorEl = $("#reflect-error");
  button.disabled = true;
  button.textContent = "Reflecting…";
  resultEl.hidden = true;
  errorEl.hidden = true;
  try {
    const result = await api("/api/patterns/reflect", { method: "POST", body: JSON.stringify({ query: $("#patterns-query").value }) });
    const sources = Array.isArray(result.based_on) ? result.based_on : [];
    resultEl.innerHTML = `<div class="reflect-result-head"><h2>Hindsight reflection</h2></div><div class="reflect-result-body">${escapeHTML(result.text || "Hindsight returned no reflection text.")}</div>${sources.length ? `<div class="reflect-sources"><strong>Supporting memory content returned by the API</strong>${sources.map(item => `<article class="reflect-memory"><span class="provenance-badge unverified">Outcome unverified from this response</span><p>${escapeHTML(item.text || "")}</p>${item.type ? `<span class="memory-record-meta">Record type: ${escapeHTML(item.type)}</span>` : ""}</article>`).join("")}</div><p class="reflect-source-note">The current Reflect response does not provide memory IDs, context, or outcome metadata for these sources.</p>` : "<p class=\"reflect-source-note\">No supporting memory records were included in this response.</p>"}`;
    resultEl.hidden = false;
  } catch (error) {
    errorEl.textContent = error.message;
    errorEl.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Run Reflect";
  }
}

function statusPill(element, text, tone = "unknown") {
  element.textContent = text;
  element.className = `status-pill ${tone}`;
}

function setIntegrationState(name, value) {
  const known = typeof value === "boolean";
  const label = known ? (value ? "Configured" : "Not configured") : "Unknown";
  const tone = known ? (value ? "good" : "bad") : "unknown";
  const dot = $(`#${name}-dot`);
  const stateLabel = $(`#${name}-state`);
  if (dot) { dot.classList.toggle("good", known && value); dot.classList.toggle("bad", known && !value); }
  if (stateLabel) stateLabel.textContent = label;
  if (name === "hindsight") {
    const patternsDot = $("#patterns-dot");
    patternsDot.classList.toggle("good", known && value);
    patternsDot.classList.toggle("bad", known && !value);
  }
  const dashboardLabel = $(`#dashboard-${name}-state`);
  const dashboardDot = $(`#dashboard-${name}-dot`);
  if (dashboardLabel) dashboardLabel.textContent = label;
  if (dashboardDot) { dashboardDot.classList.toggle("good", known && value); dashboardDot.classList.toggle("bad", known && !value); }
  const config = $(`#configuration-${name}`);
  if (config) statusPill(config, label, tone);
}

function renderConfiguration() {
  if (state.health && typeof state.health.public_demo_mode === "boolean") {
    const enabled = state.health.public_demo_mode;
    statusPill($("#access-mode-badge"), enabled ? "Public demo" : "Private access", enabled ? "info" : "unknown");
    $("#public-mode-value").textContent = enabled ? "Enabled" : "Disabled";
    $("#token-mode-value").textContent = enabled ? "Not required" : "Required for API access";
  } else {
    statusPill($("#access-mode-badge"), "Unknown");
    $("#public-mode-value").textContent = "Unknown";
    $("#token-mode-value").textContent = "Unknown";
  }
  if (state.configuration) {
    setIntegrationState("groq", state.configuration.groq_configured === true ? true : state.configuration.groq_configured === false ? false : null);
    setIntegrationState("hindsight", state.configuration.hindsight_configured === true ? true : state.configuration.hindsight_configured === false ? false : null);
  }
  $("#configuration-error").hidden = !state.configurationError;
  $("#configuration-error").innerHTML = state.configurationError ? `${escapeHTML(state.configurationError)} <button class="text-button" type="button" id="configuration-retry">Retry configuration request</button>` : "";
}

async function loadConfiguration(force = false) {
  if (force) {
    healthRequest = null;
    publicDemoMode = null;
    state.health = null;
    state.configuration = null;
  }
  state.configurationError = "";
  const results = await Promise.allSettled([getHealth(), api("/api/config")]);
  if (results[0].status === "fulfilled") {
    state.health = results[0].value;
    if (typeof state.health.public_demo_mode === "boolean") publicDemoMode = state.health.public_demo_mode;
  }
  if (results[1].status === "fulfilled") state.configuration = results[1].value;
  const failures = results.filter(result => result.status === "rejected").map(result => result.reason.message);
  if (failures.length) state.configurationError = failures.join(" · ");
  if (!state.health && !state.configuration) state.configurationError ||= "Configuration status is unavailable.";
  setIntegrationState("groq", state.configuration?.groq_configured === true ? true : state.configuration?.groq_configured === false ? false : null);
  setIntegrationState("hindsight", state.configuration?.hindsight_configured === true ? true : state.configuration?.hindsight_configured === false ? false : null);
  renderConfiguration();
  renderDashboard();
}

function renderDashboard() {
  const error = $("#dashboard-error");
  if (state.incidentsError && !state.incidentsLoaded) {
    $("#dashboard-scope").textContent = "Incident data unavailable";
    $("#metric-total").textContent = "—";
    $("#metric-investigating").textContent = "—";
    $("#metric-resolved").textContent = "—";
    $("#metric-unresolved").textContent = "—";
    $("#dashboard-recent").innerHTML = `<p class="empty-state">Incident records could not be loaded.</p>`;
    $("#dashboard-analysis").innerHTML = `<p class="empty-state">Analysis summaries are unavailable.</p>`;
    error.innerHTML = `${escapeHTML(state.incidentsError)} <button class="text-button" type="button" data-retry-incidents>Retry incident request</button>`;
    error.hidden = false;
  } else {
    const items = state.incidents;
    const counts = { investigating: 0, resolved: 0, unresolved: 0 };
    items.forEach(item => { const status = incidentStatus(item); if (Object.hasOwn(counts, status)) counts[status] += 1; });
    $("#metric-total").textContent = String(items.length);
    $("#metric-investigating").textContent = String(counts.investigating);
    $("#metric-resolved").textContent = String(counts.resolved);
    $("#metric-unresolved").textContent = String(counts.unresolved);
    $("#dashboard-scope").textContent = `Latest ${items.length} returned incident record${items.length === 1 ? "" : "s"} · API maximum 200`;
    const recent = items.slice(0, 6);
    $("#dashboard-recent").innerHTML = recent.length ? recent.map(item => `<div class="dashboard-row"><button class="dashboard-row-link" type="button" data-open-incident="${escapeHTML(item.id)}"><span class="dashboard-row-title">${escapeHTML(item.service || "Untitled service")}</span><span class="dashboard-row-meta">INC-${shortId(item.id)}${item.deployment ? ` · ${escapeHTML(item.deployment)}` : ""}</span></button>${statusBadge(incidentStatus(item))}<time>${formatDate(item.updated_at || item.created_at)}</time></div>`).join("") : `<p class="empty-state">No incident records have been returned yet.</p>`;
    const analyzed = items.filter(item => item.analysis && (item.analysis.summary || item.analysis.causes?.length)).slice(0, 5);
    $("#dashboard-analysis").innerHTML = analyzed.length ? analyzed.map(item => `<article class="analysis-row"><div class="analysis-row-title"><button type="button" data-open-incident="${escapeHTML(item.id)}">${escapeHTML(item.service || `INC-${shortId(item.id)}`)}</button>${statusBadge(incidentStatus(item))}</div><p>${escapeHTML(item.analysis.summary || item.analysis.causes?.[0]?.title || "Analysis available")}</p></article>`).join("") : `<p class="empty-state">No saved analysis summaries are available.</p>`;
    $$('[data-open-incident]', $("#dashboard-recent")).forEach(button => button.addEventListener("click", () => openIncident(button.dataset.openIncident)));
    $$('[data-open-incident]', $("#dashboard-analysis")).forEach(button => button.addEventListener("click", () => openIncident(button.dataset.openIncident)));
  }
  if (state.incidentsError) {
    error.innerHTML = `${escapeHTML(state.incidentsError)} <button class="text-button" type="button" data-retry-incidents>Retry incident request</button>`;
    error.hidden = false;
  } else error.hidden = true;
  if (state.configuration) {
    setIntegrationState("groq", state.configuration.groq_configured === true ? true : state.configuration.groq_configured === false ? false : null);
    setIntegrationState("hindsight", state.configuration.hindsight_configured === true ? true : state.configuration.hindsight_configured === false ? false : null);
  }
}

function updateMemoryFilter(button) {
  state.memoryFilter = button.dataset.memoryFilter;
  $$(".memory-tab").forEach(tab => {
    const selected = tab === button;
    tab.classList.toggle("active", selected);
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  $("#memory-records").setAttribute("aria-labelledby", button.id);
  renderMemoryCenter();
}

async function boot() {
  await Promise.all([loadIncidents(), loadConfiguration()]);
  showView("dashboard");
  renderDashboard(); renderIncidents(); renderMemoryCenter(); renderConfiguration();
}

document.addEventListener("click", event => {
  const target = event.target.closest("[data-view]");
  if (target) { event.preventDefault(); showView(target.dataset.view, { focus: false }); }
  if (event.target.closest("[data-retry-incidents]")) loadIncidents(true);
});
$("[data-home-link]").addEventListener("click", event => { event.preventDefault(); showView("dashboard"); });
$("#incident-search").addEventListener("input", renderIncidents);
$("#incident-status-filter").addEventListener("change", renderIncidents);
$("#memory-search").addEventListener("input", renderMemoryCenter);
$$(".memory-tab").forEach(tab => {
  tab.addEventListener("click", () => updateMemoryFilter(tab));
  tab.addEventListener("keydown", event => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const tabs = $$(".memory-tab");
    const index = tabs.indexOf(tab);
    const next = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : (index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
    tabs[next].focus();
    updateMemoryFilter(tabs[next]);
  });
});
$("#analysis-form").addEventListener("submit", submitAnalysis);
$("#analysis-logs").addEventListener("input", event => { $("#log-character-count").textContent = event.currentTarget.value.length.toLocaleString(); });
$("#reflect-button").addEventListener("click", runReflect);
$("#configuration-refresh").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true; button.textContent = "Refreshing…";
  await loadConfiguration(true);
  button.disabled = false; button.textContent = "Refresh status";
});
$("#configuration-error").addEventListener("click", event => {
  if (event.target.closest("#configuration-retry")) loadConfiguration(true);
});
$("#mobile-more-button").addEventListener("click", () => $("#mobile-more-dialog").showModal());
$("#close-more").addEventListener("click", () => $("#mobile-more-dialog").close());
$("#mobile-more-dialog").addEventListener("click", event => { if (event.target === $("#mobile-more-dialog")) $("#mobile-more-dialog").close(); });
$("#mobile-more-dialog").addEventListener("cancel", () => $("#mobile-more-button").focus());
$("#mobile-more-dialog").addEventListener("close", () => $("#mobile-more-button").focus());
boot();
