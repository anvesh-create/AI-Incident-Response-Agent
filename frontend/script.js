const state = { incidents: [], currentId: null, current: null, recalled: [], pendingOutcome: null };
let accessToken = "";
let accessTokenPromise = null;
let resolveAccessToken = null;
let publicDemoMode = null;
let publicModePromise = null;
const $ = (selector, root = document) => root.querySelector(selector);
const escapeHTML = (value = "") => String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
const shortId = id => String(id || "").slice(0, 8).toUpperCase();
const formatDate = value => value ? new Date(value).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "—";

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

async function isPublicDemoMode() {
  if (publicDemoMode !== null) return publicDemoMode;
  if (!publicModePromise) {
    publicModePromise = fetch("/api/health", { cache: "no-store" })
      .then(response => response.ok ? response.json() : {})
      .then(data => { publicDemoMode = data.public_demo_mode === true; return publicDemoMode; })
      .catch(() => { publicDemoMode = false; return false; });
  }
  return publicModePromise;
}

async function api(path, options = {}, mayRetryAuth = true) {
  const needsToken = path.startsWith("/api/") && path !== "/api/health" && !(await isPublicDemoMode());
  const token = needsToken ? await requestAccessToken() : "";
  const response = await fetch(path, { ...options, headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...(needsToken ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) } });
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

function showView(name) {
  document.querySelectorAll(".view").forEach(view => view.classList.toggle("active", view.id === `view-${name}`));
  document.querySelectorAll(".nav-item").forEach(button => {
    const active = button.dataset.view === name || (name === "detail" && button.dataset.view === "incidents");
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  const names = { incidents: "Incidents", new: "New analysis", patterns: "Patterns", detail: "Incident detail" };
  $("#breadcrumb-current").textContent = names[name] || "Incidents";
  $("#notice").hidden = true;
  if (name === "incidents") loadIncidents();
}

function statusBadge(status) {
  const label = status === "resolved" ? "Resolved" : status === "unresolved" ? "Unresolved" : "Investigating";
  return `<span class="badge ${escapeHTML(status || "investigating")}">${label}</span>`;
}

function renderIncidents() {
  const query = $("#incident-search").value.trim().toLowerCase();
  const status = $("#incident-status-filter").value;
  const items = state.incidents.filter(item => {
    const searchMatch = [item.service, item.provider, item.deployment, item.commit_sha, item.status, item.analysis?.summary, item.analysis?.causes?.[0]?.title].join(" ").toLowerCase().includes(query);
    const statusMatch = status === "all" || (item.status || "investigating") === status;
    return searchMatch && statusMatch;
  });
  $("#incident-count").textContent = String(state.incidents.length);
  $("#incident-summary").textContent = `${items.length} incident${items.length === 1 ? "" : "s"}`;
  const rows = $("#incident-rows");
  const cards = $("#incident-card-list");
  if (!items.length) {
    const emptyText = query || status !== "all" ? "No incidents match these filters." : "No incidents yet. Analyze a deployment log to start an investigation.";
    rows.innerHTML = `<tr><td colspan="5" class="empty-row">${emptyText}</td></tr>`;
    cards.innerHTML = `<p class="empty-card">${emptyText}</p>`;
    return;
  }
  rows.innerHTML = items.map(item => {
    const cause = item.analysis?.causes?.[0]?.title || item.analysis?.summary || "Analysis unavailable";
    const context = [item.deployment, item.commit_sha && `commit ${item.commit_sha}`].filter(Boolean).join(" · ");
    return `<tr class="incident-row" data-id="${escapeHTML(item.id)}" tabindex="0" role="button" aria-label="Open incident ${shortId(item.id)}">
      <td><span class="incident-id">${escapeHTML(item.service || "Untitled service")}</span><span class="incident-meta">INC-${shortId(item.id)}${context ? ` · ${escapeHTML(context)}` : ""}</span></td>
      <td>${escapeHTML(item.provider || "—")}</td><td class="cause-cell">${escapeHTML(cause)}</td><td>${statusBadge(item.status)}</td><td>${formatDate(item.updated_at || item.created_at)}</td>
    </tr>`;
  }).join("");
  cards.innerHTML = items.map(item => {
    const cause = item.analysis?.causes?.[0]?.title || item.analysis?.summary || "Analysis unavailable";
    const context = [item.deployment || "No deployment label", item.commit_sha && `commit ${item.commit_sha}`].filter(Boolean).join(" · ");
    return `<article class="incident-card incident-row" data-id="${escapeHTML(item.id)}" tabindex="0" role="button" aria-label="Open incident ${shortId(item.id)} for ${escapeHTML(item.service || "untitled service")}">
      <div class="incident-card-heading"><div><strong>${escapeHTML(item.service || "Untitled service")}</strong><span class="incident-meta">INC-${shortId(item.id)} · ${escapeHTML(context)}</span></div>${statusBadge(item.status)}</div>
      <div class="incident-card-meta"><span><b>Provider</b> ${escapeHTML(item.provider || "—")}</span><span><b>Updated</b> ${formatDate(item.updated_at || item.created_at)}</span></div>
      <div class="incident-card-cause"><span>Likely cause</span><p>${escapeHTML(cause)}</p></div>
    </article>`;
  }).join("");
  document.querySelectorAll(".incident-row").forEach(row => {
    row.addEventListener("click", () => openIncident(row.dataset.id));
    row.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openIncident(row.dataset.id); } });
  });
}

async function loadIncidents() {
  try { state.incidents = await api("/api/incidents"); renderIncidents(); }
  catch (error) {
    const message = escapeHTML(error.message);
    $("#incident-rows").innerHTML = `<tr><td colspan="5" class="empty-row">${message}</td></tr>`;
    $("#incident-card-list").innerHTML = `<p class="empty-card">${message}</p>`;
  }
}

function causeMarkup(cause) {
  const confidence = cause.confidence ? `${escapeHTML(cause.confidence)} confidence` : "";
  const evidence = (cause.evidence || []).filter(item => item.source === "current_log" || !item.source).map(item => `<div class="evidence-line current-log-evidence"><span class="evidence-label">Submitted log · line ${escapeHTML(item.line || "?")}</span><code>${escapeHTML(item.excerpt || "")}</code></div>`).join("");
  return `<article class="cause-item"><div class="cause-title-row"><h3 class="cause-title">${escapeHTML(cause.title || "Likely cause")}</h3><span class="confidence">${confidence}</span></div><p class="cause-explanation">${escapeHTML(cause.explanation || "")}</p>${evidence ? `<div class="evidence">${evidence}</div>` : "<span class='helper-text'>No supporting current-log excerpt was returned.</span>"}</article>`;
}

function recalledOutcome(memory) {
  const context = String(memory.context || "").trim().toLowerCase();
  const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
  const result = String(metadata.result || "").trim().toLowerCase();
  if (result === "failed" || context === "failed troubleshooting attempt") return "failed_attempt";
  if (context === "user-confirmed incident resolution" && String(metadata.status || "").toLowerCase() === "resolved" && String(metadata.confirmed_by_user || "").toLowerCase() === "true") return "confirmed_resolution";
  return "unverified";
}

function memoryProvenance(memory) {
  const metadata = memory.metadata && typeof memory.metadata === "object" ? memory.metadata : {};
  const fields = [
    ["Hindsight memory ID", memory.id], ["Document ID", memory.document_id], ["Context", memory.context],
    ["Record type", memory.type], ["Incident ID", metadata.incident_id], ["Outcome status", metadata.status || metadata.result],
    ["User confirmed", metadata.confirmed_by_user],
  ].filter(([, value]) => value !== undefined && value !== null && value !== "");
  return `<details class="memory-provenance"><summary>Memory provenance</summary><dl>${fields.map(([label, value]) => `<div><dt>${escapeHTML(label)}</dt><dd><code>${escapeHTML(value)}</code></dd></div>`).join("")}</dl></details>`;
}

function deduplicateMemoriesForDisplay(memories) {
  const unique = new Map();
  let duplicateCount = 0;
  for (const memory of memories) {
    const outcome = recalledOutcome(memory);
    const textKey = String(memory.text || "").trim().toLowerCase().replace(/\s+/g, " ");
    const key = memory.document_id ? `${outcome}:document:${memory.document_id}` : `${outcome}:text:${textKey || memory.id || "unknown"}`;
    if (!unique.has(key)) unique.set(key, memory); else duplicateCount += 1;
  }
  return { memories: [...unique.values()], duplicateCount };
}

function recommendationMarkup(item, index) {
  const knownIds = new Set(state.recalled.map(memory => String(memory.id || "")));
  const refs = (item.memory_references || []).filter(memory => memory.id && knownIds.has(String(memory.id)));
  const memoryHTML = refs.map(memory => {
    const outcome = recalledOutcome(memory);
    const label = outcome === "confirmed_resolution" ? "Confirmed resolution" : outcome === "failed_attempt" ? "Failed attempt · not a fix" : "Unverified memory";
    return `<article class="recommendation-memory ${outcome}"><div class="recommendation-memory-heading"><span class="provenance-badge ${outcome}">${label}</span></div><p>${escapeHTML(memory.text || "")}</p>${memoryProvenance(memory)}</article>`;
  }).join("");
  const sourceLabel = refs.length ? "Prior experience" : item.source === "general_suggestion" ? "General suggestion" : "Historical reference unavailable";
  return `<article class="recommendation"><span class="recommendation-number" aria-hidden="true">${index + 1}</span><div class="recommendation-content"><div class="recommendation-heading"><span class="provenance-badge ${refs.length ? "prior" : item.source === "general_suggestion" ? "general" : "unavailable"}">${sourceLabel}</span></div><strong>${escapeHTML(item.step || "Review the deployment output")}</strong>${item.rationale ? `<p class="recommendation-rationale">${escapeHTML(item.rationale)}</p>` : ""}${memoryHTML}</div></article>`;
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
  const memories = uniqueMemories.length ? `<p class="memory-summary">${uniqueMemories.length} unique record${uniqueMemories.length === 1 ? "" : "s"}${duplicateCount ? ` · ${duplicateCount} duplicate result${duplicateCount === 1 ? "" : "s"} grouped` : ""}</p>${uniqueMemories.map(memory => {
    const outcome = recalledOutcome(memory);
    const label = outcome === "confirmed_resolution" ? "Confirmed resolution" : outcome === "failed_attempt" ? "Failed attempt" : "Unverified memory";
    return `<article class="memory-item ${outcome}"><span class="provenance-badge ${outcome}">${label}</span><p>${escapeHTML(memory.text || "")}</p>${memoryProvenance(memory)}</article>`;
  }).join("")}` : `<div class="memory-empty">${incident.id ? "Hindsight returned no relevant memories for this investigation." : "No memories were included."}</div>`;
  const attemptsHTML = attempts.length ? attempts.map(attempt => {
    const label = attempt.result === "failed" ? "Failed" : attempt.result === "helped" ? "Helped · not confirmed" : "Inconclusive";
    const tone = attempt.result === "failed" ? "failed_attempt" : attempt.result === "helped" ? "helped" : "inconclusive";
    return `<article class="attempt"><div><strong>${escapeHTML(attempt.description)}</strong>${attempt.notes ? `<small>${escapeHTML(attempt.notes)}</small>` : ""}</div><span class="provenance-badge ${tone}">${label}</span></article>`;
  }).join("") : `<p class="helper-text">No troubleshooting attempts recorded.</p>`;
  const memoryDiagnostics = analysis.memory_diagnostics || {};
  const memorySelection = Number.isInteger(memoryDiagnostics.selected_memory_candidate_count) ? `${memoryDiagnostics.selected_memory_candidate_count} eligible memories passed to analysis` : "Memory selection details unavailable";
  $("#incident-detail").innerHTML = `
    <button class="back-button" data-back>← Back to incidents</button>
    <div class="detail-heading"><div><div class="eyebrow">INCIDENT ${shortId(incident.id)}</div><h1 id="detail-title">${escapeHTML(incident.service || "Deployment failure")}</h1><div class="detail-meta"><span>${escapeHTML(incident.provider || "CI provider not specified")}</span><span>${escapeHTML(incident.deployment || "Deployment not specified")}</span>${incident.commit_sha ? `<span>Commit ${escapeHTML(incident.commit_sha)}</span>` : ""}<span>Created ${formatDate(incident.created_at)}</span>${incident.secrets_redacted ? "<span>Secrets redacted</span>" : ""}</div></div>${statusBadge(incident.status)}</div>
    <div class="detail-grid">
      <div class="detail-column">
        <section class="content-panel"><div class="content-panel-head"><h2>Root-cause analysis</h2><span class="section-source current-log">Current logs</span></div><div class="content-panel-body">${analysis.summary ? `<p class="analysis-summary">${escapeHTML(analysis.summary)}</p>` : ""}${causes.length ? causes.map(causeMarkup).join("") : `<p class="helper-text">No root-cause analysis is available. The incident may have failed before analysis completed.</p>`}${analysis.caveats?.length ? `<p class="analysis-caveat">${analysis.caveats.map(escapeHTML).join(" · ")}</p>` : ""}</div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Recommendations</h2><span class="section-source advisory">Advisory only · no production actions</span></div><div class="content-panel-body">${recommendations.length ? recommendations.map(recommendationMarkup).join("") : `<p class="helper-text">No troubleshooting recommendations returned.</p>`}</div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Submitted logs</h2><span class="helper-text">Redacted before external requests</span></div><pre class="raw-log">${escapeHTML(incident.logs || "")}</pre></section>
      </div>
      <div class="detail-column">
        <section class="content-panel"><div class="content-panel-head"><h2>Related experience</h2><span class="memory-label"><span class="status-dot ${recalled.length ? "good" : ""}"></span> Hindsight results · ${recalled.length}</span></div><div class="content-panel-body">${memories}<p class="memory-selection-note">${escapeHTML(memorySelection)}</p></div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Troubleshooting history</h2><span class="helper-text">Failed attempts stay distinct from fixes</span></div><div class="content-panel-body">${attemptsHTML}<form class="attempt-form" id="attempt-form"><label for="attempt-description">What did you try?</label><input id="attempt-description" name="description" required minlength="3" placeholder="Describe the troubleshooting step"><label for="attempt-result">Result</label><select id="attempt-result" name="result" aria-label="Attempt result"><option value="failed">Failed</option><option value="inconclusive">Inconclusive</option><option value="helped">Helped, not confirmed</option></select><label for="attempt-notes">Notes <span class="optional-label">Optional</span></label><textarea id="attempt-notes" name="notes" placeholder="What did you observe?"></textarea><button class="button" type="submit">Record attempt</button></form></div></section>
        <section class="content-panel"><div class="content-panel-head"><h2>Record outcome</h2></div><div class="content-panel-body"><form class="outcome-form" id="outcome-form"><p class="outcome-note">Only your final confirmation retains a resolution as a successful fix.</p><label for="outcome-text">Observed outcome</label><textarea id="outcome-text" name="outcome" required minlength="3" placeholder="Describe the fix and how you verified it"></textarea><div class="outcome-actions" id="outcome-actions"><button class="button button-primary" name="status" value="resolved" type="submit">Review resolution</button><button class="button" name="status" value="unresolved" type="submit">Mark unresolved</button></div><div class="resolution-review" id="resolution-review" hidden aria-live="polite"><h3>Confirm this resolution</h3><p>Review the outcome below. It will be retained as a user-confirmed resolution only after you select the final confirmation.</p><blockquote id="resolution-review-text"></blockquote><div class="review-actions"><button class="button" id="cancel-resolution" type="button">Back to edit</button><button class="button button-primary" id="confirm-resolution" type="button">Confirm and retain resolution</button></div></div></form></div></section>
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
  try { const incident = await api(`/api/incidents/${encodeURIComponent(id)}`); renderDetail(incident, incident.recalled_memories || []); }
  catch (error) { notify(error.message); }
}

async function submitAnalysis(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("#analyze-button");
  button.disabled = true; button.textContent = "Recalling & analyzing…"; form.setAttribute("aria-busy", "true");
  try {
    const payload = Object.fromEntries(new FormData(form).entries());
    const result = await api("/api/incidents/analyze", { method: "POST", body: JSON.stringify(payload) });
    state.incidents.unshift(result);
    renderDetail(result, result.recalled_memories || []);
    notify(result.secrets_redacted ? "Analysis complete. Secret-like values were redacted before external requests." : "Analysis complete. Review the supporting log evidence before acting.", true);
  } catch (error) { notify(error.message); }
  finally { button.disabled = false; button.textContent = "Recall history & analyze"; form.removeAttribute("aria-busy"); }
}

async function submitAttempt(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = Object.fromEntries(new FormData(form).entries());
  try {
    const result = await api(`/api/incidents/${encodeURIComponent(state.currentId)}/attempts`, { method: "POST", body: JSON.stringify(payload) });
    const incident = await api(`/api/incidents/${encodeURIComponent(state.currentId)}`);
    renderDetail(incident, state.recalled);
    notify(result.retained_in_hindsight ? "Failed troubleshooting attempt saved locally and retained in Hindsight." : "Attempt saved locally. A non-failed attempt is not retained as a failure.", true);
  } catch (error) { notify(error.message); }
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
    renderDetail(incident, state.recalled);
    await loadIncidents();
    notify(result.retained_in_hindsight ? "User-confirmed resolution retained in Hindsight." : "Unresolved outcome saved locally; it was not marked as a successful fix.", true);
  } catch (error) { notify(error.message); }
}

async function runReflect() {
  const button = $("#reflect-button");
  const resultEl = $("#reflect-result");
  button.disabled = true; button.textContent = "Reflecting…"; resultEl.hidden = true;
  try {
    const result = await api("/api/patterns/reflect", { method: "POST", body: JSON.stringify({ query: $("#patterns-query").value }) });
    resultEl.innerHTML = `<div>${escapeHTML(result.text || "Hindsight returned no reflection text.")}</div>${result.based_on?.length ? `<div class="reflect-sources"><strong>Supporting memories</strong>${result.based_on.map(item => `<article class="reflect-memory"><span class="provenance-badge ${recalledOutcome(item)}">${recalledOutcome(item) === "confirmed_resolution" ? "Confirmed resolution" : recalledOutcome(item) === "failed_attempt" ? "Failed attempt" : "Unverified memory"}</span><p>${escapeHTML(item.text || "")}</p>${memoryProvenance(item)}</article>`).join("")}</div>` : ""}`;
    resultEl.hidden = false;
  } catch (error) { notify(error.message); }
  finally { button.disabled = false; button.textContent = "Run reflect"; }
}

async function loadConfig() {
  try {
    const result = await api("/api/config");
    const update = (name, configured) => {
      $(`#${name}-dot`).classList.toggle("good", configured);
      $(`#${name}-dot`).classList.toggle("bad", !configured);
      $(`#${name}-state`).textContent = configured ? "Configured" : "Not configured";
    };
    update("hindsight", result.hindsight_configured);
    update("groq", result.groq_configured);
    $("#patterns-dot").classList.toggle("good", result.hindsight_configured);
  } catch { /* health/config state remains visibly unknown rather than assumed connected */ }
}

document.querySelectorAll("[data-view]").forEach(button => button.addEventListener("click", () => showView(button.dataset.view)));
$("#analysis-form").addEventListener("submit", submitAnalysis);
$("#incident-search").addEventListener("input", renderIncidents);
$("#incident-status-filter").addEventListener("change", renderIncidents);
$("#analysis-form textarea[name='logs']").addEventListener("input", event => { $("#log-character-count").textContent = event.currentTarget.value.length.toLocaleString(); });
$("#reflect-button").addEventListener("click", runReflect);
loadConfig();
loadIncidents();
