const state = {
  workspace: null,
  investigations: [],
  activeInvestigation: null,
  investigationTab: 'summary',
  evidenceCandidates: [],
  evidenceSelections: null,
  evidenceFilter: "all",
  evidenceDraft: null,
  responseActions: null,
  operationsQueue: null,
  operationsFilter: "all",
  operationsPage: 0,
  activeOperationsItemId: null,
  detectionTab: "overview",
  detectionSeverity: "all",
  detectionAlertPage: 0,
  detectionRuleFilter: "all",
  detectionRulePage: 0,
  activeDetectionAlertId: null,
  activeDetectionRuleId: null,
  securityAnalysis: null,
  analysisTab: "overview",
  analysisEntityResult: null,
  analysisEntityDiscovery: null,
  analysisTechniqueQuery: "",
  analysisTimelineFilters: {},
  analysisTimelineSort: "oldest",
  reporting: null,
  reportingTab: "overview",
  investigationReport: null,
  systemWorkspace: null,
  systemTab: "status",
  reasoningSummary: null,
  activeCaseId: null,
  investigationDetailOpen: false,
  investigationPage: 0,
  caseDetailOpen: false,
  casePage: 0,
  view: "overview",
  search: "",
  runningScenario: false,
  ingestPreview: null,
  ingestFileFormats: [],
  demo: { active: false, step: 0 },
};

const viewMetadata = {
  overview: ['Command Center', 'Review current generated analysis and durable analyst operations.'],
  operations: ['Operations Queue', 'Prioritized attention derived from authoritative Investigation state.'],
  investigations: ['Investigations', 'Review durable analyst workspaces and their current context.'],
  cases: ['Cases', 'Triage generated cases and inspect their evidence and quality.'],
  detection: ['Detection', 'Review machine alerts, deterministic rules, ATT&CK context, and detection health.'],
  analysis: ['Security Analysis', 'Explore patterns, entities, relationships, observed ATT&CK activity, chronology, and Hunts.'],
  reporting: ['Reporting', 'Review existing reports, durable Investigation presentations, executive context, and supported artifacts.'],
  system: ['System', 'Inspect local platform, configuration, asset, storage, and environment state.'],
  graph: ['Investigation Graph', 'Explore structured entities and relationships in a selected case.'],
  hunts: ['Hunt Findings', 'Review structured hunt projections from the current analysis.'],
};
const demoSteps = [
  { label: 'Generate', title: 'Generate Scenario', view: 'overview' },
  { label: 'Dashboard', title: 'Review Dashboard', view: 'overview' },
  { label: 'Case', title: 'Open Highest-Risk Case', view: 'cases' },
  { label: 'Graph', title: 'Review Entity Graph', view: 'graph' },
  { label: 'Detection', title: 'Review Detection Health', view: 'detection', detectionTab: 'health' },
  { label: 'Report', title: 'Open Incident Report', view: 'overview', report: true },
];

const $ = (selector) => document.querySelector(selector);
const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[char]));
const asArray = (value) => Array.isArray(value) ? value : [];

function formatUtcTimestamp(value, fallback = 'Timestamp unavailable') {
  if (!value) return fallback;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return String(value);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const hour = String(parsed.getUTCHours()).padStart(2, '0');
  const minute = String(parsed.getUTCMinutes()).padStart(2, '0');
  return `${months[parsed.getUTCMonth()]} ${parsed.getUTCDate()}, ${parsed.getUTCFullYear()} · ${hour}:${minute} UTC`;
}

function presentationTime(value, fallback) {
  const node = document.createElement('time');
  node.className = 'technical-id muted';
  node.textContent = formatUtcTimestamp(value, fallback);
  if (value) {
    node.dateTime = String(value);
    node.title = String(value);
  }
  return node;
}

function severityClass(value) { return String(value || "low").toLowerCase(); }
function caseRisk(caseItem) { return Number(caseItem.risk_score || caseItem.risk || 0); }
function qualityScore(caseItem) { return Number((caseItem.case_quality || {}).quality_score || 0); }
function matchesSearch(item) { return JSON.stringify(item).toLowerCase().includes(state.search.toLowerCase()); }

async function loadWorkspace() {
  const [workspaceResponse, investigationsResponse, operationsResponse] = await Promise.all([
    fetch('/api/workspace'),
    fetch('/api/investigations'),
    fetch('/api/operations-queue', { cache: 'no-store' }),
  ]);
  if (!workspaceResponse.ok) throw new Error('Unable to load workspace');
  if (!investigationsResponse.ok) throw new Error('Unable to load investigations');
  if (!operationsResponse.ok) throw new Error('Unable to load analyst operations queue');
  state.workspace = await workspaceResponse.json();
  state.investigations = await investigationsResponse.json();
  state.operationsQueue = await operationsResponse.json();
  if (!state.activeCaseId && state.workspace.cases.length) state.activeCaseId = state.workspace.cases[0].case_id;
  render();
}

async function runScenario() {
  const scenario = $('#scenarioSelect').value;
  state.runningScenario = true;
  renderScenarioButton();
  try {
    const response = await fetch('/api/scenario', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario }),
    });
    const contentType = response.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await response.json() : { error: await response.text() };
    if (!response.ok) {
      const message = payload.error || 'Unable to run demo scenario';
      if (message.includes('<!DOCTYPE') || message.includes('<html')) {
        throw new Error('The web server needs to be restarted so the new demo switcher endpoint is available.');
      }
      throw new Error(message);
    }
    state.workspace = payload.workspace;
    state.activeCaseId = state.workspace.cases[0]?.case_id || null;
    state.caseDetailOpen = false;
    state.casePage = 0;
    render();
  } finally {
    state.runningScenario = false;
    renderScenarioButton();
  }
}

async function uploadIngestFile() {
  const input = $('#ingestFileInput');
  const files = Array.from(input?.files || []);
  if (!files.length) return;
  if (files.length > 10) throw new Error('Select no more than 10 files per bundle.');
  invalidateIngestPreview();
  const button = $('#uploadIngestButton');
  const formats = selectedIngestFormats(files);
  const isBundle = files.length > 1;
  const file = files[0];
  state.runningScenario = true;
  if (button) { button.disabled = true; button.textContent = 'Previewing...'; }
  try {
    const query = formats[0] ? `?format=${encodeURIComponent(formats[0])}` : '';
    const formData = isBundle ? new FormData() : null;
    if (formData) {
      formData.append('formats', JSON.stringify(formats));
      files.forEach((bundleFile, index) => formData.append(`file_${index}`, bundleFile, bundleFile.name));
    }
    const response = await fetch(isBundle ? '/api/ingest/bundle/preview' : `/api/ingest/preview${query}`, {
      method: 'POST',
      headers: isBundle ? {} : { 'X-Filename': encodeURIComponent(file.name) },
      body: formData || file,
    });
    const contentType = response.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await response.json() : { error: await response.text() };
    renderIngestResult({
      filename: isBundle ? `${files.length} files` : file.name,
      eventCount: payload.event_count,
      alertCount: payload.alert_count,
      caseCount: payload.case_count,
      alertsBySeverity: payload.alerts_by_severity,
      fileSummaries: payload.files,
      diagnostics: payload.diagnostics,
      preview: response.ok,
      error: response.ok ? null : (payload.error || 'Unable to ingest uploaded file'),
    });
    if (!response.ok) throw new Error(payload.error || 'Unable to ingest uploaded file');
    state.ingestPreview = { files, formats };
    $('#confirmIngestButton').hidden = false;
    $('#confirmIngestButton').disabled = false;
  } catch (error) {
    state.ingestPreview = null;
    $('#confirmIngestButton').hidden = true;
    throw error;
  } finally {
    state.runningScenario = false;
    if (button) { button.disabled = !input?.files?.length; button.textContent = 'Preview Upload'; }
  }
}

async function confirmIngestFile() {
  const input = $('#ingestFileInput');
  const files = Array.from(input?.files || []);
  const formats = selectedIngestFormats(files);
  const previewMatches = files.length === state.ingestPreview?.files?.length
    && files.every((file, index) => file === state.ingestPreview.files[index])
    && formats.every((format, index) => format === state.ingestPreview.formats[index]);
  if (!files.length || !previewMatches) {
    invalidateIngestPreview();
    return;
  }
  const isBundle = files.length > 1;
  const file = files[0];
  const button = $('#confirmIngestButton');
  state.runningScenario = true;
  if (button) { button.disabled = true; button.textContent = 'Analyzing...'; }
  try {
    const query = formats[0] ? `?format=${encodeURIComponent(formats[0])}` : '';
    const formData = isBundle ? new FormData() : null;
    if (formData) {
      formData.append('formats', JSON.stringify(formats));
      files.forEach((bundleFile, index) => formData.append(`file_${index}`, bundleFile, bundleFile.name));
    }
    const response = await fetch(isBundle ? '/api/ingest/bundle' : `/api/ingest${query}`, {
      method: 'POST',
      headers: isBundle ? {} : { 'X-Filename': encodeURIComponent(file.name) },
      body: formData || file,
    });
    const contentType = response.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await response.json() : { error: await response.text() };
    renderIngestResult({
      filename: isBundle ? `${files.length} files` : file.name,
      eventCount: payload.event_count,
      fileSummaries: payload.files,
      diagnostics: payload.diagnostics,
      error: response.ok ? null : (payload.error || 'Unable to ingest uploaded file'),
    });
    if (!response.ok) throw new Error(payload.error || 'Unable to ingest uploaded file');
    state.workspace = payload.workspace;
    state.activeCaseId = state.workspace.cases[0]?.case_id || null;
    state.caseDetailOpen = false;
    state.casePage = 0;
    state.ingestPreview = null;
    input.value = '';
    state.ingestFileFormats = [];
    renderIngestFileFormats([]);
    $('#confirmIngestButton').hidden = true;
    render();
  } catch (error) {
    throw error;
  } finally {
    state.runningScenario = false;
    if (button) { button.disabled = !input?.files?.length; button.textContent = 'Replace Workspace & Analyze'; }
    if (state.ingestPreview && button) {
      $('#confirmIngestButton').disabled = false;
      $('#confirmIngestButton').textContent = 'Replace Workspace & Analyze';
    }
  }
}

function defaultIngestFormat(file) {
  const extension = String(file?.name || '').split('.').pop().toLowerCase();
  return ({ jsonl: 'jsonl', csv: 'windows-security-csv', evtx: 'windows-security-evtx' })[extension] || '';
}

function selectedIngestFormats(files) {
  if (files.length <= 1) return [$('#ingestFormatSelect')?.value || ''];
  return files.map((_file, index) => state.ingestFileFormats[index] || '');
}

function renderIngestFileFormats(files) {
  const single = $('#ingestSingleFormatControl');
  const list = $('#ingestFileFormats');
  if (!single || !list) return;
  single.hidden = files.length > 1;
  list.hidden = files.length <= 1;
  if (files.length <= 1) { list.innerHTML = ''; return; }
  const formats = [
    ['', 'Choose format'],
    ['jsonl', 'JSONL'],
    ['windows-security-csv', 'Windows Security CSV'],
    ['windows-security-evtx', 'Windows Security EVTX'],
    ['linux-auth-log', 'Linux SSH auth log'],
    ['linux-auditd', 'Linux auditd'],
    ['nginx-access-log', 'nginx access log'],
  ];
  list.innerHTML = files.map((file, index) => `
    <div class="ingest-file-row">
      <span>${escapeHtml(file.name)}</span>
      <label for="ingestFormat${index}">Format</label>
      <select id="ingestFormat${index}" data-ingest-format-index="${index}">
        ${formats.map(([value, label]) => `<option value="${escapeHtml(value)}">${escapeHtml(label)}</option>`).join('')}
      </select>
    </div>`).join('');
  list.querySelectorAll('[data-ingest-format-index]').forEach((select) => {
    const index = Number(select.dataset.ingestFormatIndex);
    select.value = state.ingestFileFormats[index] || '';
    select.addEventListener('change', () => {
      state.ingestFileFormats[index] = select.value;
      invalidateIngestPreview();
    });
  });
}

function invalidateIngestPreview() {
  state.ingestPreview = null;
  const confirmation = $('#confirmIngestButton');
  if (confirmation) { confirmation.hidden = true; confirmation.disabled = true; }
  const result = $('#ingestResult');
  if (result) result.hidden = true;
}

function renderIngestResult({ filename, eventCount, alertCount, caseCount, alertsBySeverity = {}, fileSummaries = [], diagnostics = [], preview = false, error = null }) {
  const result = $('#ingestResult');
  if (!result) return;
  const safeDiagnostics = asArray(diagnostics);
  const counts = safeDiagnostics.reduce((total, item) => {
    const level = String(item?.level || 'info').toLowerCase();
    total[level] = (total[level] || 0) + 1;
    return total;
  }, {});
  const details = safeDiagnostics.map((item) => {
    const level = String(item?.level || 'info').toLowerCase();
    const location = [item?.row ? `row ${item.row}` : '', item?.field || ''].filter(Boolean).join(' · ');
    return `<li><strong>${escapeHtml(level)}</strong>${location ? ` <span>${escapeHtml(location)}</span>` : ''}: ${escapeHtml(item?.message || 'Input diagnostic')}</li>`;
  }).join('');
  const previewCounts = Object.entries(alertsBySeverity || {})
    .map(([severity, count]) => `${escapeHtml(severity)} ${escapeHtml(count)}`)
    .join(' · ');
  const fileBreakdown = asArray(fileSummaries).map((item) =>
    `<li>${escapeHtml(item.filename)}: ${escapeHtml(item.event_count)} events</li>`
  ).join('');
  const summary = error
    ? `<strong>Upload could not be analyzed</strong><p>${escapeHtml(error)}</p>`
    : preview
      ? `<strong>Preview: ${escapeHtml(filename)}</strong><p>${escapeHtml(eventCount ?? 0)} events · ${escapeHtml(alertCount ?? 0)} alerts · ${escapeHtml(caseCount ?? 0)} potential cases</p><p>Workspace unchanged. Confirm below to replace it${previewCounts ? ` · ${previewCounts}` : ''}.</p>${fileBreakdown ? `<details><summary>Files in bundle</summary><ul>${fileBreakdown}</ul></details>` : ''}${safeDiagnostics.length ? `<p>${safeDiagnostics.length} input note${safeDiagnostics.length === 1 ? '' : 's'}${counts.warning ? ` · ${counts.warning} warning${counts.warning === 1 ? '' : 's'}` : ''}${counts.error ? ` · ${counts.error} error${counts.error === 1 ? '' : 's'}` : ''}</p>` : '<p>No input issues reported.</p>'}`
      : `<strong>Analyzed ${escapeHtml(filename)}</strong><p>${escapeHtml(eventCount ?? 0)} events loaded${safeDiagnostics.length ? ` · ${safeDiagnostics.length} input note${safeDiagnostics.length === 1 ? '' : 's'}` : ' · no input issues reported'}${counts.warning ? ` · ${counts.warning} warning${counts.warning === 1 ? '' : 's'}` : ''}${counts.error ? ` · ${counts.error} error${counts.error === 1 ? '' : 's'}` : ''}</p>`;
  result.innerHTML = `${summary}${details ? `<details><summary>Input diagnostics</summary><ul>${details}</ul></details>` : ''}`;
  result.hidden = false;
  result.classList.toggle('has-error', Boolean(error || counts.error));
  result.classList.toggle('has-warning', !error && Boolean(counts.warning));
}

function renderScenarioButton() {
  const button = $('#runScenarioButton');
  const startButton = $('#startDemoButton');
  if (button) {
    button.disabled = state.runningScenario;
    button.textContent = state.runningScenario ? 'Generating...' : 'Generate Scenario';
  }
  if (startButton) {
    startButton.disabled = state.runningScenario;
    startButton.textContent = state.runningScenario ? 'Generating...' : 'Start Guided Demo';
  }
}

function scenarioLabel() {
  const selected = $('#scenarioSelect')?.selectedOptions?.[0]?.textContent;
  return selected || state.workspace?.scenario_label || 'Demo';
}

function renderDemoGuide() {
  const guide = $('#demoGuide');
  if (!guide) return;
  guide.hidden = !state.demo.active;
  if (!state.demo.active) return;
  const activeStep = demoSteps[state.demo.step] || demoSteps[0];
  $('#demoGuideTitle').textContent = `${scenarioLabel()} | ${activeStep.title}`;
  $('#demoSteps').innerHTML = demoSteps.map((step, index) => {
    const status = index < state.demo.step ? 'done' : index === state.demo.step ? 'active' : '';
    return `
      <button class="demo-step ${status}" data-demo-step="${index}" type="button">
        <span class="demo-step-number mono">${index + 1}</span>
        <span>${escapeHtml(step.label)}</span>
      </button>`;
  }).join('');
  $('#nextDemoStepButton').textContent = state.demo.step >= demoSteps.length - 1 ? 'Open Report' : 'Next';
  document.querySelectorAll('.demo-step').forEach((button) => button.addEventListener('click', () => goToDemoStep(Number(button.dataset.demoStep))));
}

function highestRiskCaseId() {
  const cases = asArray(state.workspace?.cases);
  const topCase = [...cases].sort((a, b) => caseRisk(b) - caseRisk(a))[0];
  return topCase?.case_id || null;
}

function goToDemoStep(stepIndex) {
  state.demo.step = Math.max(0, Math.min(stepIndex, demoSteps.length - 1));
  const step = demoSteps[state.demo.step];
  if (step.detectionTab) state.detectionTab = step.detectionTab;
  if (step.view === 'cases' || step.view === 'graph') {
    state.activeCaseId = highestRiskCaseId() || state.activeCaseId;
    if (step.view === 'cases') state.caseDetailOpen = true;
  }
  setView(step.view);
  render();
}

async function startGuidedDemo() {
  state.demo.active = true;
  state.demo.step = 0;
  renderDemoGuide();
  await runScenario();
  goToDemoStep(1);
}

function advanceGuidedDemo() {
  if (!state.demo.active) return;
  if (state.demo.step >= demoSteps.length - 1) {
    window.open('/artifact?file=report.html', '_blank', 'noopener');
    state.demo.active = false;
    render();
    return;
  }
  goToDemoStep(state.demo.step + 1);
}

function setView(view) {
  const target = $(`#${view}View`);
  if (!target || !viewMetadata[view]) return;
  if (state.view === 'detection' && view !== 'detection') resetDetectionDrilldowns();
  if (state.view === 'investigations' && view !== 'investigations') setInvestigationOrigin(null);
  state.view = view;
  document.querySelectorAll('.nav-tab').forEach((button) => {
    const active = button.dataset.view === view;
    button.classList.toggle('active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view').forEach((section) => section.classList.remove('active'));
  target.classList.add('active');
  const [title, description] = viewMetadata[view];
  $('#pageTitle').textContent = title;
  $('#pageDescription').textContent = description;
  $('#appSidebar')?.classList.remove('open');
  $('#sidebarToggle')?.setAttribute('aria-expanded', 'false');
}

function renderOverview() {
  renderCommandCenter();
}
function sortedCases() {
  const sort = $('#caseSort')?.value || 'risk';
  let cases = asArray(state.workspace.cases).filter(matchesSearch);
  if (sort === 'quality') cases.sort((a, b) => qualityScore(b) - qualityScore(a));
  else if (sort === 'time') cases.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
  else cases.sort((a, b) => caseRisk(b) - caseRisk(a));
  return cases;
}

function renderEntityChips(caseItem) {
  const iocs = caseItem.iocs || {};
  const chips = [
    ...asArray(iocs.users).map((value) => ['User', value]),
    ...asArray(iocs.hosts).map((value) => ['Host', value]),
    ...asArray(iocs.ips).map((value) => ['IP', value]),
  ];
  return chips.length ? `<div class="entity-chips">${chips.map(([label, value]) => `<span class="entity-chip"><span>${label}</span>${escapeHtml(value)}</span>`).join('')}</div>` : '';
}

function renderInsightList(items, emptyText) {
  const rows = asArray(items);
  return rows.length ? `<div class="insight-list">${rows.map((item) => `<div class="insight-card">${escapeHtml(item)}</div>`).join('')}</div>` : `<div class="muted">${escapeHtml(emptyText)}</div>`;
}

function renderCaseStats(caseItem, quality) {
  const timelineCount = asArray(caseItem.timeline).length;
  const evidenceCount = asArray(quality.key_evidence).length || asArray(caseItem.evidence).length;
  const entityCount = asArray((caseItem.iocs || {}).users).length + asArray((caseItem.iocs || {}).hosts).length + asArray((caseItem.iocs || {}).ips).length;
  return `
    <div class="case-stat-grid">
      <div><span>Risk</span><strong>${caseRisk(caseItem)}</strong></div>
      <div><span>Quality</span><strong>${qualityScore(caseItem)}/100</strong></div>
      <div><span>Evidence</span><strong>${evidenceCount}</strong></div>
      <div><span>Timeline</span><strong>${timelineCount}</strong></div>
      <div><span>Entities</span><strong>${entityCount}</strong></div>
    </div>`;
}

function showCasePane(detailOpen) {
  state.caseDetailOpen = detailOpen;
  $('#caseListPanel').hidden = detailOpen;
  $('#caseDetailPanel').hidden = !detailOpen;
}

function renderCases() {
  const cases = sortedCases();
  const selected = cases.find((caseItem) => caseItem.case_id === state.activeCaseId);
  if (!selected && cases.length) state.activeCaseId = cases[0].case_id;
  const list = $('#caseList');
  if (!cases.length) {
    state.casePage = 0;
    list.replaceChildren(queryNode('p', 'empty-state', 'No matching cases.'));
  } else {
    renderWorkbenchPages(list, cases.length, (rows, start, end) => {
      rows.innerHTML = cases.slice(start, end).map((caseItem) => `
        <button type="button" class="case-row ${caseItem.case_id === state.activeCaseId ? 'active' : ''}" data-case-id="${escapeHtml(caseItem.case_id)}">
          <div class="case-title">${escapeHtml(caseItem.title)}</div>
          <div class="case-meta">
            <span class="pill ${severityClass(caseItem.severity)}">${escapeHtml(caseItem.severity)}</span>
            <span class="pill">Risk ${caseRisk(caseItem)}</span>
            <span class="pill">Quality ${qualityScore(caseItem)}/100</span>
            <span class="pill mono">${escapeHtml(caseItem.case_id)}</span>
          </div>
        </button>`).join('');
      Array.from(rows.children).forEach((button, index) => {
        button.addEventListener('click', () => {
          const caseItem = cases[start + index];
          state.activeCaseId = caseItem.case_id;
          rows.querySelector('.case-row.active')?.classList.remove('active');
          button.classList.add('active');
          renderCaseDetail(caseItem);
          showCasePane(true);
          $('#backToCasesButton').focus();
        });
      });
    }, { initialPage: state.casePage, onPageChange: (page) => { state.casePage = page; } });
  }
  showCasePane(Boolean(selected && state.caseDetailOpen));
  if (state.caseDetailOpen) renderCaseDetail(selected);
}

function renderCaseDetail(caseItem) {
  if (!caseItem) {
    $('#caseDetail').innerHTML = '<div class="empty-state">Select a case to review.</div>';
    return;
  }
  const quality = caseItem.case_quality || {};
  const findings = asArray(quality.key_findings);
  const guidance = asArray(quality.containment_guidance || caseItem.containment_guidance);
  const evidence = asArray(quality.key_evidence);
  const timeline = asArray(caseItem.timeline);
  const entities = renderEntityChips(caseItem);
  const renderEvidenceRow = (item) => `
    <div class="evidence-row">
      <div class="evidence-head">
        <span class="pill mono">${escapeHtml(item.rule_id)}</span>
        <span class="pill ${escapeHtml(severityClass(item.severity))}">${escapeHtml(item.severity)}</span>
        <span class="mono muted">${escapeHtml(item.timestamp)}</span>
      </div>
      <strong>${escapeHtml(item.title)}</strong>
      <p>${escapeHtml(item.why_it_matters)}</p>
    </div>`;
  $('#caseDetail').innerHTML = `
    <div class="case-brief">
      <div class="case-detail-hero">
        <div>
          <h2>${escapeHtml(caseItem.title)}</h2>
          <div class="pill-row" style="margin-top:10px;"><span class="pill mono">${escapeHtml(caseItem.case_id)}</span><span class="pill ${escapeHtml(severityClass(caseItem.severity))}">${escapeHtml(caseItem.severity)}</span><span class="pill">${escapeHtml(caseItem.status || 'New')}</span></div>
        </div>
      </div>
      <div class="workspace-actions">
        <button id="createInvestigationButton" class="primary-button" type="button">Create Investigation</button>
      </div>
      <div id="caseInvestigationForm"></div>
      ${renderCaseStats(caseItem, quality)}
      <section class="brief-section"><h3>Executive Summary</h3><p class="summary-copy">${escapeHtml(quality.executive_summary || caseItem.summary || 'No executive summary available.')}</p></section>
      ${entities ? `
        <details class="brief-section summary-disclosure">
          <summary>Affected Entities</summary>
          ${entities}
        </details>` : ''}
      <details class="brief-section summary-disclosure">
        <summary>Key Findings (${findings.length})</summary>
        ${renderInsightList(findings, 'No key findings generated.')}
      </details>
      <details class="brief-section summary-disclosure">
        <summary>Containment Guidance (${guidance.length})</summary>
        ${renderInsightList(guidance, 'No containment guidance generated.')}
      </details>
      <details class="brief-section summary-disclosure">
        <summary>Key Evidence (${evidence.length})</summary>
        <div id="caseDetailEvidence" class="evidence-list"></div>
      </details>
      <details class="brief-section summary-disclosure">
        <summary>Timeline (${timeline.length})</summary>
        <div id="caseDetailTimeline" class="timeline-list"></div>
      </details>
    </div>`;
  const evidenceTarget = $('#caseDetailEvidence');
  if (evidence.length) {
    renderWorkbenchPages(evidenceTarget, evidence.length, (rows, start, end) => {
      rows.classList.add('evidence-list');
      rows.innerHTML = evidence.slice(start, end).map(renderEvidenceRow).join('');
    });
  } else {
    evidenceTarget.append(queryNode('p', 'muted', 'No key evidence available.'));
  }
  const timelineTarget = $('#caseDetailTimeline');
  if (timeline.length) {
    renderWorkbenchPages(timelineTarget, timeline.length, (rows, start, end) => {
      rows.innerHTML = timeline.slice(start, end)
        .map((item, index) => renderCaseTimelineRow(item, start + index)).join('');
    });
  } else {
    timelineTarget.append(queryNode('p', 'muted', 'No timeline available.'));
  }
  const createButton = $('#createInvestigationButton');
  if (createButton) createButton.addEventListener('click', () => {
    createInvestigationFromCase(caseItem, createButton);
  });
}

function renderCaseTimelineRow(item, index) {
  return `
    <div class="timeline-item">
      <div class="timeline-index mono">${index + 1}</div>
      <div>
        <div class="timeline-head">
          <span class="mono muted">${escapeHtml(item.timestamp)}</span>
          <span class="pill ${escapeHtml(severityClass(item.severity))}">${escapeHtml(item.severity)}</span>
          <span class="pill mono">${escapeHtml(item.rule_id)}</span>
        </div>
        <strong>${escapeHtml(item.title)}</strong>
      </div>
    </div>`;
}

function nodeTypeLabel(type) {
  return String(type || 'entity').replace(/_/g, ' ');
}

function relationshipLabel(value) {
  return String(value || 'related').replace(/_/g, ' ');
}

function graphNodeLabel(value) {
  const label = String(value || 'unknown');
  return label.length > 16 ? `${label.slice(0, 15)}...` : label;
}

function graphCase() {
  const selected = $('#graphCaseSelect')?.value || state.activeCaseId;
  return asArray(state.workspace.cases).find((caseItem) => caseItem.case_id === selected) || asArray(state.workspace.cases)[0];
}

function renderGraphCaseSelect() {
  const select = $('#graphCaseSelect');
  if (!select) return;
  const cases = asArray(state.workspace.cases);
  select.innerHTML = cases.map((caseItem) => `<option value="${escapeHtml(caseItem.case_id)}">${escapeHtml(caseItem.title)}</option>`).join('');
  if (cases.some((caseItem) => caseItem.case_id === state.activeCaseId)) select.value = state.activeCaseId;
}

function graphLayout(nodes) {
  const order = ['ip', 'user', 'host', 'scheduled_task', 'service', 'group'];
  const fallback = 'entity';
  const grouped = {};
  nodes.forEach((node) => {
    const type = order.includes(node.type) ? node.type : fallback;
    grouped[type] = grouped[type] || [];
    grouped[type].push(node);
  });
  const columns = order.filter((type) => grouped[type]?.length);
  if (grouped[fallback]?.length) columns.push(fallback);
  const positions = {};
  columns.forEach((type, columnIndex) => {
    const group = grouped[type];
    const x = columns.length === 1 ? 450 : 90 + columnIndex * (720 / Math.max(1, columns.length - 1));
    group.forEach((node, index) => {
      const y = group.length === 1 ? 170 : 80 + index * (220 / Math.max(1, group.length - 1));
      positions[node.id] = { x, y };
    });
  });
  return positions;
}

function renderGraph() {
  renderGraphCaseSelect();
  const caseItem = graphCase();
  if (!caseItem) {
    $('#graphWorkspace').innerHTML = '<div class="empty-state">No cases available for graph review.</div>';
    return;
  }
  const graph = caseItem.web_graph || {};
  const nodes = Object.values(graph.nodes || {});
  const edges = asArray(graph.edges);
  const summary = graph.summary || {};
  const primaryPath = asArray(graph.primary_path);
  const primaryPairs = new Set(primaryPath.slice(0, -1).map((node, index) => `${node}->${primaryPath[index + 1]}`));
  const positions = graphLayout(nodes);
  const edgeLines = edges.map((edge) => {
    const source = positions[edge.source];
    const target = positions[edge.target];
    if (!source || !target) return '';
    const midX = (source.x + target.x) / 2;
    const midY = (source.y + target.y) / 2;
    const primary = primaryPairs.has(`${edge.source}->${edge.target}`);
    const severity = severityClass(edge.severity);
    return `<g><line x1="${source.x}" y1="${source.y}" x2="${target.x}" y2="${target.y}" class="graph-edge graph-edge-${severity} ${primary ? 'graph-edge-primary' : ''}" /><text x="${midX}" y="${midY - 6}" class="graph-edge-label">${escapeHtml(relationshipLabel(edge.relationship))}</text></g>`;
  }).join('');
  const nodeMarks = nodes.map((node) => {
    const pos = positions[node.id] || { x: 450, y: 170 };
    const risk = Number(node.risk || 0);
    const safeType = String(node.type || 'entity').replace(/[^a-z0-9_-]/gi, '-').toLowerCase();
    const primary = primaryPath.includes(node.id);
    return `<g class="graph-node graph-node-${safeType} ${primary ? 'graph-node-primary' : ''}" transform="translate(${pos.x}, ${pos.y})">
      <circle r="30"></circle>
      <text y="-4" text-anchor="middle" class="graph-node-label">${escapeHtml(graphNodeLabel(node.id))}</text>
      <text y="13" text-anchor="middle" class="graph-node-type">${escapeHtml(nodeTypeLabel(node.type))} | risk ${risk}</text>
    </g>`;
  }).join('');
  const primaryPathMarkup = primaryPath.length ? `<div class="graph-path mono">${primaryPath.map((node) => `<span>${escapeHtml(node)}</span>`).join('<b>-></b>')}</div>` : '<div class="muted">No primary path available.</div>';
  const relationshipRows = edges.map((edge) => `
    <div class="relationship-row relationship-${severityClass(edge.severity)}">
      <div class="relationship-route"><span class="pill mono">${escapeHtml(edge.source)}</span> <span class="muted">-></span> <span class="pill mono">${escapeHtml(edge.target)}</span></div>
      <div class="relationship-title"><strong>${escapeHtml(relationshipLabel(edge.relationship))}</strong><span class="pill ${severityClass(edge.severity)}">${escapeHtml(edge.severity || 'medium')}</span><span class="pill">Confidence ${escapeHtml(edge.confidence ?? 0)}%</span></div>
      <p>${escapeHtml(edge.evidence || 'Case relationship evidence')}</p>
    </div>`).join('');
  const hasGraph = Boolean(((caseItem.web_graph || {}).summary || {}).total_nodes);
  $('#graphWorkspace').innerHTML = `
    <div class="graph-header">
      <div>
        <h3>${escapeHtml(caseItem.title)}</h3>
        <p>${hasGraph ? 'Primary path highlights the strongest entity chain SOC-Forge reconstructed from indicators, alerts, and timeline evidence.' : 'No graph data available for this case.'}</p>
      </div>
      <div class="graph-stat-row">
        <span class="pill">Entities ${summary.total_nodes || 0}</span>
        <span class="pill">Relationships ${summary.total_edges || 0}</span>
        <span class="pill">Timeline ${graph.timeline_count || 0}</span>
        <span class="pill">Alerts ${graph.alert_count || 0}</span>
      </div>
    </div>
    <div class="graph-path-panel">
      <div class="metric-label">Primary Investigation Path</div>
      ${primaryPathMarkup}
    </div>
    <div class="graph-layout">
      <svg class="graph-canvas" viewBox="0 0 900 340" role="img" aria-label="Investigation entity relationship graph">
        ${edgeLines}
        ${nodeMarks}
      </svg>
      <div class="relationship-list">
        <h3>Relationship Evidence</h3>
        ${relationshipRows || '<div class="muted">No relationships found for this case.</div>'}
      </div>
    </div>`;
}

function renderHunts() {
  const hunts = asArray(state.workspace.hunts).filter(matchesSearch);
  $('#huntsList').innerHTML = hunts.length ? hunts.map((hunt) => `<div class="evidence-row"><div class="evidence-head"><span class="pill mono">${escapeHtml(hunt.hunt_id)}</span><span class="pill ${severityClass(hunt.severity)}">${escapeHtml(hunt.severity)}</span><span class="pill">${escapeHtml(hunt.confidence || 'confidence n/a')}</span></div><strong>${escapeHtml(hunt.title)}</strong><p>${escapeHtml(hunt.summary || '')}</p></div>`).join('') : '<div class="empty-state">No matching hunt findings.</div>';
}

function render() {
  if (!state.workspace) return;
  renderScenarioButton();
  renderDemoGuide();
  renderOverview();
  renderCases();
  renderGraph();
  renderInvestigations();
  renderDetectionWorkspace();
  renderSecurityAnalysis();
  renderReportingWorkspace();
  renderSystemWorkspace();
  if (state.operationsQueue) renderOperationsQueue();
  setView(state.view);
}

const sidebarToggle = $('#sidebarToggle');
if (sidebarToggle) sidebarToggle.addEventListener('click', () => {
  const sidebar = $('#appSidebar');
  const open = !sidebar?.classList.contains('open');
  sidebar?.classList.toggle('open', open);
  sidebarToggle.setAttribute('aria-expanded', String(open));
});
document.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  const sidebar = $('#appSidebar');
  if (!sidebar?.classList.contains('open')) return;
  sidebar.classList.remove('open');
  sidebarToggle?.setAttribute('aria-expanded', 'false');
  sidebarToggle?.focus();
});
document.querySelectorAll('.nav-tab').forEach((button) => button.addEventListener('click', () => {
  setView(button.dataset.view);
  if (button.dataset.view === 'investigations') {
    loadInvestigationSummaries()
      .then(renderInvestigations)
      .catch((error) => alert(error.message));
  }
  if (button.dataset.view === 'operations') {
    loadOperationsQueue().catch((error) => alert(error.message));
  }
  if (button.dataset.view === 'analysis') {
    loadSecurityAnalysis().catch(showAnalysisError);
  }
  if (button.dataset.view === 'reporting') {
    loadReportingWorkspace().catch(showReportingError);
  }
  if (button.dataset.view === 'system') {
    loadSystemWorkspace().catch(showSystemError);
  }
}));
bindDetectionWorkspace();
bindSecurityAnalysis();
bindReportingSystem();
$('#refreshButton').addEventListener('click', () => {
  loadWorkspace().then(() => {
    if (state.view === 'operations') return loadOperationsQueue();
    return undefined;
  }).catch((error) => alert(error.message));
});
$('#runScenarioButton').addEventListener('click', () => runScenario().catch((error) => { state.runningScenario = false; renderScenarioButton(); alert(error.message); }));
if ($('#ingestFileInput')) $('#ingestFileInput').addEventListener('change', (event) => {
  invalidateIngestPreview();
  const files = Array.from(event.target.files || []);
  state.ingestFileFormats = files.map(defaultIngestFormat);
  renderIngestFileFormats(files);
  $('#uploadIngestButton').disabled = !event.target.files?.length;
});
if ($('#ingestFormatSelect')) $('#ingestFormatSelect').addEventListener('change', invalidateIngestPreview);
if ($('#uploadIngestButton')) $('#uploadIngestButton').addEventListener('click', () => uploadIngestFile().catch((error) => {
  state.runningScenario = false;
  $('#uploadIngestButton').disabled = !$('#ingestFileInput')?.files?.length;
  $('#uploadIngestButton').textContent = 'Preview Upload';
  alert(error.message);
}));
if ($('#confirmIngestButton')) $('#confirmIngestButton').addEventListener('click', () => confirmIngestFile().catch((error) => {
  state.runningScenario = false;
  const button = $('#confirmIngestButton');
  button.disabled = false;
  button.textContent = 'Replace Workspace & Analyze';
  alert(error.message);
}));
$('#investigationListSearch').addEventListener('input', () => {
  state.investigationPage = 0;
  renderInvestigationList(state.activeInvestigation?.investigation?.investigation_id);
});
$('#backToInvestigationsButton').addEventListener('click', returnToInvestigationList);
$('#backToInvestigationSourceButton').addEventListener('click', returnToInvestigationSource);
if ($('#refreshInvestigationsButton')) $('#refreshInvestigationsButton').addEventListener('click', () => {
  loadInvestigationSummaries().then(renderInvestigations).catch((error) => alert(error.message));
});

$('#startDemoButton').addEventListener('click', () => startGuidedDemo().catch((error) => { state.runningScenario = false; renderScenarioButton(); alert(error.message); }));
$('#nextDemoStepButton').addEventListener('click', advanceGuidedDemo);
$('#closeDemoButton').addEventListener('click', () => { state.demo.active = false; render(); });
$('#searchInput').addEventListener('input', (event) => {
  state.search = event.target.value;
  state.casePage = 0;
  state.caseDetailOpen = false;
  state.detectionAlertPage = 0;
  state.detectionRulePage = 0;
  render();
});
$('#caseSort').addEventListener('change', () => {
  state.casePage = 0;
  renderCases();
});
$('#backToCasesButton').addEventListener('click', () => {
  showCasePane(false);
  const row = $('#caseList .case-row.active');
  (row || $('#caseSort')).focus();
});
bindOperationsQueue();
bindCommandCenter();

if ($('#graphCaseSelect')) $('#graphCaseSelect').addEventListener('change', (event) => { state.activeCaseId = event.target.value; renderCases(); renderGraph(); });

loadWorkspace().catch((error) => {
  document.body.innerHTML = `<main class="main"><section class="panel"><h1>Unable to load SOC-Forge output</h1><p>${escapeHtml(error.message)}</p></section></main>`;
});
