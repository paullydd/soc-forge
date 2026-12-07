function investigationErrorMessage(payload, fallback) {
  return payload?.error?.message || fallback;
}

async function investigationRequest(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = await response.json();
  if (
    response.status === 409
    && payload?.error?.code === 'revision_conflict'
    && payload.error.investigation_id
  ) {
    await refreshInvestigationAfterConflict(payload.error.investigation_id);
  }
  if (!response.ok) {
    throw new Error(
      investigationErrorMessage(payload, 'Investigation request failed'),
    );
  }
  return payload;
}

async function refreshInvestigationAfterConflict(investigationId) {
  const current = state.activeInvestigation;
  if (current?.investigation?.investigation_id !== investigationId) return;
  const openRequest = investigationOpenRequest;
  const response = await fetch(
    `/api/investigations/${encodeURIComponent(investigationId)}`,
    { cache: 'no-store' },
  );
  if (!response.ok) return;
  const fresh = await response.json();
  if (state.activeInvestigation !== current || investigationOpenRequest !== openRequest) return;
  state.activeInvestigation = fresh;
  await loadInvestigationSummaries();
  await loadEvidenceSelections();
  await loadReasoning();
  await loadFindings();
  await loadResponseActions();
  if (state.activeInvestigation === fresh && investigationOpenRequest === openRequest) {
    renderInvestigations();
  }
}

async function loadInvestigationSummaries() {
  const response = await fetch('/api/investigations');
  if (!response.ok) throw new Error('Unable to load investigations');
  state.investigations = await response.json();
}

let investigationOpenRequest;

async function openInvestigation(investigationId, initialPayload = null) {
  const request = {};
  investigationOpenRequest = request;
  const base = `/api/investigations/${encodeURIComponent(investigationId)}`;
  let payload, selections, reasoning, findings, actions;
  try {
    [payload, selections, reasoning, findings, actions] = await Promise.all([
      initialPayload ?? investigationRequest('GET', base),
      evidenceGet(`${base}/evidence/selections`),
      reasoningGet(`${base}/reasoning`),
      investigationRequest('GET', `${base}/findings`),
      fetchResponseActions(`${base}/response-actions`),
    ]);
  } catch (error) {
    if (investigationOpenRequest !== request) return false;
    throw error;
  }
  if (investigationOpenRequest !== request) return false;

  const previousId = state.activeInvestigation?.investigation?.investigation_id;
  state.activeInvestigation = payload;
  state.investigationDetailOpen = true;
  if (previousId !== investigationId) state.investigationTab = 'summary';
  state.evidenceCandidates = [];
  state.evidenceDraft = null;
  state.evidenceSelections = selections;
  state.reasoningSummary = reasoning;
  state.findings = findings;
  state.responseActions = actions;
  renderInvestigations();
  return true;
}

let investigationOrigin = null;

function setInvestigationOrigin(origin) {
  investigationOrigin = origin;
  const back = $('#backToInvestigationSourceButton');
  back.hidden = !origin;
  if (origin) {
    const labels = {
      operations: 'Operations Queue', overview: 'Command Center',
      analysis: 'Security Analysis', cases: 'case details',
    };
    back.textContent = 'Back to ' + labels[origin.view];
  }
}

function returnToInvestigationSource() {
  const origin = investigationOrigin;
  if (!origin) return;
  setInvestigationOrigin(null);
  setView(origin.view);
  if (origin.trigger?.isConnected) origin.trigger.focus();
  else $(`.nav-tab[data-view="${origin.view}"]`)?.focus();
}

async function openInvestigationFromView(investigationId, trigger, tab = 'summary', loadDetail) {
  const origin = { view: state.view, trigger };
  const pending = openInvestigation(investigationId);
  const request = investigationOpenRequest;
  if (!await pending) return;
  if (state.view !== origin.view || !trigger?.isConnected) return;
  if (loadDetail && await loadDetail() === false) return;
  if (state.view !== origin.view || !trigger.isConnected || investigationOpenRequest !== request
    || state.activeInvestigation?.investigation?.investigation_id !== investigationId) return;
  setInvestigationOrigin(origin);
  setView('investigations');
  setInvestigationTab(tab);
  $('#backToInvestigationSourceButton').focus();
}

function createInvestigationFromCase(caseItem, trigger) {
  showAnalystForm($('#caseInvestigationForm'), trigger, 'Create investigation', [
    { name: 'investigation_id', label: 'Investigation ID' },
    { name: 'title', label: 'Title override (optional)', optional: true },
    { name: 'owner', label: 'Owner (optional)', optional: true },
  ], (values) => saveInvestigationFromCase(caseItem, trigger, values), '#createInvestigationButton',
  () => state.view === 'cases' && state.caseDetailOpen && state.activeCaseId === caseItem.case_id);
}

async function saveInvestigationFromCase(caseItem, trigger, values) {
  const origin = { view: state.view, trigger };
  const stillOnCase = () => state.view === origin.view && state.caseDetailOpen
    && state.activeCaseId === caseItem.case_id && trigger.isConnected;
  if (!stillOnCase()) return false;
  const investigationId = values.investigation_id.trim();
  if (!window.confirm(`Create investigation ${investigationId}?`)) return false;

  const created = await investigationRequest('POST', '/api/investigations', {
    investigation_id: investigationId,
    case_ids: [caseItem.case_id],
    title: values.title,
    owner: values.owner,
  });
  await loadInvestigationSummaries();
  if (!stillOnCase()) return false;
  if (!await openInvestigation(created.investigation.investigation_id, created) || !stillOnCase()) return false;
  $('#caseInvestigationForm')?.replaceChildren();
  setInvestigationOrigin(origin);
  setView('investigations');
  setInvestigationTab('summary');
  $('#backToInvestigationSourceButton').focus();
  return true;
}

async function updateActiveInvestigation(path, body, method = 'POST') {
  const current = state.activeInvestigation;
  if (!current) return;
  const investigationId = current.investigation.investigation_id;
  const updated = await investigationRequest(
    method,
    `/api/investigations/${encodeURIComponent(investigationId)}${path}`,
    { ...body, expected_revision: current.revision },
  );
  if (state.activeInvestigation !== current) return;
  state.activeInvestigation = updated;
  await loadInvestigationSummaries();
  renderInvestigations();
}

function selectedCaseIds(investigation) {
  return asArray(investigation.evidence_references)
    .filter((reference) => (
      reference.origin === 'scope' && reference.source_type === 'case'
    ))
    .map((reference) => reference.source_id);
}

function setInvestigationTab(tab) {
  const allowed = new Set(['summary', 'findings', 'evidence', 'timeline', 'response', 'handoff']);
  const selected = allowed.has(tab) ? tab : 'summary';
  state.investigationTab = selected;
  const panelsByTab = new Map();
  document.querySelectorAll('[data-investigation-tab-panel]').forEach((panel) => {
    const tab = panel.dataset.investigationTabPanel;
    const ids = panelsByTab.get(tab) || [];
    if (!panel.id) panel.id = 'investigation-panel-' + tab + '-' + (ids.length + 1);
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', 'investigation-tab-' + tab);
    panel.hidden = tab !== selected;
    ids.push(panel.id);
    panelsByTab.set(tab, ids);
  });
  document.querySelectorAll('[data-investigation-tab]').forEach((button) => {
    const tab = button.dataset.investigationTab;
    const active = tab === selected;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
    button.setAttribute('aria-controls', (panelsByTab.get(tab) || []).join(' '));
    button.tabIndex = active ? 0 : -1;
  });
}

async function openInvestigationDrilldown(trigger, tab, targetSelector, load) {
  const origin = state.investigationTab;
  const back = () => {
    if (!trigger.isConnected) return;
    setInvestigationTab(origin);
    trigger.focus();
  };
  if (await load(back) === false) return;
  if (!trigger.isConnected || state.investigationTab !== origin) return;
  setInvestigationTab(tab);
  $(targetSelector)?.querySelector('button')?.focus();
}

function bindInvestigationTabs() {
  document.querySelectorAll('[data-investigation-tab]').forEach((button) => {
    button.id = 'investigation-tab-' + button.dataset.investigationTab;
    button.addEventListener('click', () => setInvestigationTab(button.dataset.investigationTab));
    button.addEventListener('keydown', (event) => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      const tabs = Array.from(document.querySelectorAll('[data-investigation-tab]'));
      const current = tabs.indexOf(button);
      const target = event.key === 'Home' ? 0
        : event.key === 'End' ? tabs.length - 1
          : (current + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
      event.preventDefault();
      tabs[target].focus();
      setInvestigationTab(tabs[target].dataset.investigationTab);
    });
  });
  setInvestigationTab(state.investigationTab);
}
function showInvestigationPane(detailOpen) {
  state.investigationDetailOpen = detailOpen;
  $('#investigationListPanel').hidden = detailOpen;
  $('#investigationDetailPanel').hidden = !detailOpen;
}

function matchingInvestigationSummaries() {
  const query = $('#investigationListSearch')?.value;
  return state.investigations.filter((item) => matchesWorkspaceSearch(
    query, item.investigation_id, item.title, item.owner || 'Unassigned', item.status,
    String(item.status || '').replaceAll('_', ' '),
  ));
}

function returnToInvestigationList() {
  setInvestigationOrigin(null);
  showInvestigationPane(false);
  let row = $('#investigationList .case-row.active');
  if (!row) {
    const activeId = state.activeInvestigation?.investigation?.investigation_id;
    const index = matchingInvestigationSummaries().findIndex((item) => item.investigation_id === activeId);
    if (index >= 0) {
      state.investigationPage = Math.floor(index / workbenchPageSize);
      renderInvestigationList(activeId);
      row = $('#investigationList .case-row.active');
    }
  }
  (row || $('#investigationListSearch')).focus();
}

function renderInvestigationList(activeId) {
  const list = $('#investigationList');
  const summaries = matchingInvestigationSummaries();
  if (!summaries.length) {
    state.investigationPage = 0;
    const message = state.investigations.length
      ? 'No investigations match this search.'
      : 'No durable investigations yet. Open a case to create one.';
    list.replaceChildren(queryNode('p', 'empty-state', message));
    return;
  }
  renderWorkbenchPages(list, summaries.length, (rows, start, end) => {
    rows.innerHTML = summaries.slice(start, end).map((summary) => `
      <button type="button" class="case-row ${summary.investigation_id === activeId ? 'active' : ''}" data-investigation-id="${escapeHtml(summary.investigation_id)}">
        <div class="case-title">${escapeHtml(summary.title)}</div>
        <div class="case-meta">
          <span class="pill">${escapeHtml(summary.status)}</span>
          <span class="pill">${escapeHtml(summary.owner || 'Unassigned')}</span>
          <span class="pill mono">Revision ${escapeHtml(summary.revision)}</span>
        </div>
        <div class="mono muted compact-time" title="${escapeHtml(summary.updated_at)}">${escapeHtml(formatUtcTimestamp(summary.updated_at, 'Unknown'))}</div>
      </button>`).join('');
    Array.from(rows.children).forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          setInvestigationOrigin(null);
          if (!await openInvestigation(button.dataset.investigationId)) return;
          if (state.investigationDetailOpen) $('#backToInvestigationsButton').focus();
        } catch (error) {
          alert(error.message);
        }
      });
    });
  }, {
    initialPage: state.investigationPage,
    onPageChange: (page) => { state.investigationPage = page; },
  });
}

function renderInvestigations() {
  const detail = $('#investigationDetail');
  if (!detail) return;
  const activeId = state.activeInvestigation?.investigation?.investigation_id;
  renderInvestigationList(activeId);
  showInvestigationPane(Boolean(activeId && state.investigationDetailOpen));

  if (!state.activeInvestigation) {
    detail.innerHTML =
      '<div class="empty-state">Open a durable investigation workspace.</div>';
    return;
  }
  const { investigation, revision } = state.activeInvestigation;
  const metadata = investigation.metadata || {};
  const annotations = asArray(investigation.annotations);
  const decisions = asArray(investigation.decisions);
  const sourceAnalysis = state.activeInvestigation.source_analysis || {};
  const sourceAvailable = sourceAnalysis.available === true;
  const caseIds = selectedCaseIds(investigation);
  const caseLabel = caseIds.length > 1 ? `${caseIds[0]} +${caseIds.length - 1}` : caseIds[0] || 'None';
  detail.innerHTML = `
    <div class="case-brief">
      <header class="investigation-context-header">
        <div class="investigation-title-row">
          <h2 title="${escapeHtml(metadata.title)}">${escapeHtml(metadata.title)}</h2>
          <span class="pill investigation-status">${escapeHtml(metadata.status)}</span>
        </div>
        <div class="investigation-context-line">
          <span class="technical-id investigation-context-case" title="${escapeHtml(caseIds.join(', '))}">Case: ${escapeHtml(caseLabel)}</span>
          <span>Source analysis: ${sourceAvailable ? 'Available' : 'Unavailable'}</span>
        </div>
      </header>
      <div class="pill-row investigation-header">
        <span class="technical-id investigation-id">${escapeHtml(investigation.investigation_id)}</span>
        <span class="muted">Owner: ${escapeHtml(metadata.owner || 'Unassigned')}</span>
        <span class="technical-id muted">Revision ${escapeHtml(revision)}</span>
      </div>
      <div class="investigation-tabs" role="tablist" aria-label="Investigation workspace">
        <button type="button" role="tab" data-investigation-tab="summary">Summary</button>
        <button type="button" role="tab" data-investigation-tab="findings">Findings</button>
        <button type="button" role="tab" data-investigation-tab="evidence">Evidence</button>
        <button type="button" role="tab" data-investigation-tab="timeline">Timeline</button>
        <button type="button" role="tab" data-investigation-tab="response">Response</button>
        <button type="button" role="tab" data-investigation-tab="handoff">Handoff</button>
      </div>
      <div class="workspace-actions" data-investigation-tab-panel="summary">
        <button id="assignOwnerButton" type="button">Assign Owner</button>
        <button id="clearOwnerButton" type="button">Clear Owner</button>
        ${metadata.status === 'closed'
          ? '<button id="reopenInvestigationButton" type="button">Reopen</button>'
          : '<button id="changeStatusButton" type="button">Change Status</button>'}
        <button id="addAnnotationButton" type="button">Add Annotation</button>
      </div>
      <div id="investigationEditForm" data-investigation-tab-panel="summary"></div>
      <section class="brief-section investigation-summary-section" data-investigation-tab-panel="summary">
        <div id="investigationSummary" class="workspace-records"></div>
      </section>
      <details class="workspace-record summary-disclosure" data-investigation-tab-panel="summary">
        <summary>Source Analysis <span id="sourceAnalysisAvailability" class="badge">${sourceAvailable ? 'Available' : 'Unavailable'}</span></summary>
        <div class="investigation-context-strip">
          <span>Analysis ID <strong class="technical-id">${escapeHtml(investigation.analysis_id)}</strong></span>
          <span>Related Cases <strong class="technical-id">${escapeHtml(caseIds.join(', ') || 'None')}</strong></span>
        </div>
        <p id="sourceAnalysisStatus" class="muted" role="status">${sourceAvailable
          ? 'Available in current server session'
          : 'Unavailable in current server session'}</p>
        ${sourceAvailable
          ? ''
          : '<button id="loadSourceAnalysisButton" type="button">Load Source Analysis</button>'}
      </details>
      <details class="workspace-record summary-disclosure" data-investigation-tab-panel="summary">
        <summary>Workspace Details</summary>
        <div class="investigation-header-meta">
          <span>Created <strong class="technical-id" title="${escapeHtml(metadata.created_at)}">${escapeHtml(formatUtcTimestamp(metadata.created_at, 'Unknown'))}</strong></span>
          <span>Updated <strong class="technical-id" title="${escapeHtml(metadata.updated_at)}">${escapeHtml(formatUtcTimestamp(metadata.updated_at, 'Unknown'))}</strong></span>
        </div>
        <div class="workspace-actions">
          <button id="deleteInvestigationButton" class="danger-button" type="button">Delete Workspace</button>
        </div>
      </details>
      <section class="brief-section handoff-section" data-investigation-tab-panel="handoff">
        <div class="panel-head">
          <h3>Investigation Handoff</h3>
          <span class="pill">Read Only</span>
        </div>
        <p class="muted">Read-only export of this investigation revision.</p>
        <div class="evidence-warning">
          This bundle may contain usernames, hosts, IPs, evidence rationales, hypothesis statements, decision rationale, annotations, and case metadata. Review the generated handoff before sharing it outside the intended environment.
        </div>
        <div class="workspace-actions">
          <button id="previewHandoffButton" type="button">Preview Handoff</button>
          <button id="inspectHandoffManifestButton" type="button">Inspect Manifest</button>
          <button id="validateHandoffButton" type="button">Validate Bundle</button>
        </div>
        <details class="workspace-record summary-disclosure">
          <summary>Export options</summary>
          <form id="handoffExportForm" class="evidence-selection-form">
            <label for="handoffOutputRoot">Output location</label>
            <select id="handoffOutputRoot">
              <option value="handoffs">Analysis output / handoffs</option>
            </select>
            <label class="handoff-checkbox"><input id="handoffSensitiveAcknowledgement" type="checkbox" required> I reviewed the sensitive-data warning</label>
            <label class="handoff-checkbox"><input id="handoffOverwrite" type="checkbox"> Replace existing handoff</label>
            <p class="muted">The existing handoff will be replaced only after a new bundle is fully staged and validated.</p>
            ${sourceAvailable ? '' : '<p class="muted">Load the matching source analysis to export.</p>'}
            <div class="workspace-actions">
              <button id="exportHandoffButton" type="submit">Export Handoff</button>
            </div>
          </form>
        </details>
        <div id="handoffStatus" class="muted evidence-status" role="status"></div>
        <div id="handoffWorkspace" class="workspace-records"></div>
      </section>
      <section class="brief-section reasoning-section" data-investigation-tab-panel="summary">
        <div class="panel-head">
          <h3>Hypotheses and Decisions</h3>
          <span class="muted">Analyst-authored reasoning</span>
        </div>
        <p class="muted">States reflect analyst assessment of current evidence, not machine certainty.</p>
        <div id="reasoningCounts" class="evidence-counts"></div>
        <div class="workspace-actions">
          <button id="viewHypothesesButton" type="button">View Hypotheses</button>
          <button id="createHypothesisButton" type="button">Create Hypothesis</button>
          <button id="viewReasoningDecisionsButton" type="button">View Decisions</button>
          <button id="recordReasoningDecisionButton" type="button">Record Decision</button>
        </div>
        <div id="reasoningStatus" class="muted evidence-status" role="status"></div>
        <div id="reasoningEditForm"></div>
        <div id="reasoningWorkspace" class="workspace-records"></div>
      </section>
      <section class="brief-section response-actions-section" data-investigation-tab-panel="response">
        <div class="panel-head">
          <h3>Response Actions</h3>
          <span class="muted">Analyst-controlled response work</span>
        </div>
        <p class="muted">Creating or advancing a Response Action does not execute remediation.</p>
        <div id="responseActionCounts" class="evidence-counts"></div>
        <div class="workspace-actions">
          <button id="viewResponseActionsButton" type="button">View Actions</button>
          <button id="createResponseActionButton" type="button">Create Action</button>
        </div>
        <div id="responseActionStatus" class="muted evidence-status" role="status"></div>
        <div id="responseActionWorkspace" class="workspace-records"></div>
      </section>
      <section class="brief-section findings-section" data-investigation-tab-panel="findings">
        <div class="panel-head">
          <h3>Investigation Findings</h3>
          <span class="muted">Analyst-authored conclusions</span>
        </div>
        <p class="muted">Confidence reflects analyst assessment, not machine certainty.</p>
        <div id="findingCounts" class="evidence-counts"></div>
        <div class="workspace-actions">
          <button id="viewFindingsButton" type="button">View Findings</button>
          <button id="createFindingButton" type="button">Create Finding</button>
        </div>
        <div id="findingStatus" class="muted evidence-status" role="status"></div>
        <div id="findingWorkspace" class="workspace-records"></div>
      </section>
      <section class="brief-section workbench-section" data-investigation-tab-panel="timeline">
        <div class="panel-head">
          <h3>Timeline and Pivot Workbench</h3>
          <span class="pill">Read Only</span>
        </div>
        <p class="muted">Canonical chronology and explainable entity relationships from the matching completed analysis.</p>
        <label class="workbench-filter" for="investigationTimelineTool">
          Timeline tool
          <select id="investigationTimelineTool">
            <option value="timeline">Timeline</option>
            <option value="replay">Replay</option>
            <option value="relationships">Case Relationships</option>
            <option value="pivot">Entity Pivot</option>
          </select>
        </label>
        <div id="workbenchStaleWarning" class="evidence-warning"></div>
        <div id="workbenchStatus" class="muted evidence-status" role="status"></div>
        <section data-timeline-tool="timeline">
          <div class="workspace-actions">
            <button id="openTimelineWorkbenchButton" type="button">Open Timeline</button>
            <button id="refreshWorkbenchButton" type="button">Refresh</button>
          </div>
          <details id="workbenchFilterDisclosure">
            <summary>Filters</summary>
            <div id="workbenchFilters"></div>
          </details>
          <div id="workbenchActiveFilters" class="pill-row"></div>
          <div id="timelineRequestStatus" class="muted" role="status"></div>
          <div id="workbenchContent" class="workbench-content"></div>
        </section>
        <section class="workbench-content" data-timeline-tool="replay" hidden aria-labelledby="investigationReplayHeading">
          <h4 id="investigationReplayHeading">Investigation Replay</h4>
          <div class="workspace-actions">
            <button id="openInvestigationReplayButton" type="button">Open Replay</button>
            <button id="previousReplayEventButton" type="button" disabled>Previous</button>
            <button id="nextReplayEventButton" type="button" disabled>Next</button>
          </div>
          <div id="investigationReplayEvent" role="status" aria-atomic="true"></div>
        </section>
        <section class="workbench-content" data-timeline-tool="relationships" hidden aria-labelledby="caseRelationshipsHeading">
          <h4 id="caseRelationshipsHeading">Case Relationships</h4>
          <div class="workspace-actions">
            <button id="openCaseRelationshipsButton" type="button">Browse Case Relationships</button>
          </div>
          <p id="caseRelationshipsStatus" role="status"></p>
          <div id="caseRelationshipPivotStatus" class="muted" role="status"></div>
          <div id="caseRelationshipsContent"></div>
        </section>
        <section data-timeline-tool="pivot" hidden>
          <div class="workspace-actions">
            <button id="browseWorkbenchEntitiesButton" type="button">Browse Entities</button>
            <button id="returnToCaseRelationshipsButton" type="button" hidden>Back to Case Relationships</button>
          </div>
          <div id="pivotRequestStatus" class="muted" role="status"></div>
          <div id="workbenchPivotContent" class="workbench-content"></div>
        </section>
      </section>
      <section class="brief-section evidence-section" data-investigation-tab-panel="evidence">
        <div class="panel-head">
          <h3>Evidence</h3>
          <span id="evidenceAvailability" class="muted"></span>
        </div>
        <div id="evidenceCounts" class="evidence-counts"></div>
        <div class="workspace-actions">
          <button id="browseEvidenceButton" type="button">Browse Evidence</button>
          <button id="viewSelectedEvidenceButton" type="button">View Selected Evidence</button>
          <select id="evidenceTypeFilter" aria-label="Evidence type filter">
            <option value="all">All</option>
            <option value="event">Events</option>
            <option value="alert">Alerts</option>
            <option value="case">Cases</option>
            <option value="reconstruction_step">Reconstruction steps</option>
          </select>
        </div>
        <div id="evidenceStatus" class="muted evidence-status" role="status"></div>
        <div id="evidenceWorkspace" class="workspace-records"></div>
      </section>
      <section id="investigationNotes" class="brief-section" data-investigation-tab-panel="summary"></section>
    </div>`;
  const contextHeader = detail.querySelector('.investigation-context-header');
  contextHeader.parentElement.addEventListener('focusin', (event) => {
    const header = contextHeader.getBoundingClientRect();
    const target = event.target.getBoundingClientRect();
    if (header.top <= 1 && header.bottom > 0 && target.top < header.bottom && target.bottom > 0) {
      const gap = 8;
      window.scrollBy(0, target.top - header.bottom - gap);
    }
  });
  bindInvestigationTabs();
  bindInvestigationActions(investigation);
  renderInvestigationNotes(annotations, decisions, investigation);
  bindSourceAnalysisActions(investigation, sourceAvailable);
  bindHandoffActions();
  bindEvidenceActions();
  bindReasoningActions();
  bindFindingActions();
  bindResponseActionActions();
  bindInvestigationWorkbench();
  bindInvestigationReplay(sourceAvailable);
  bindCaseRelationships(sourceAvailable);
  renderEvidenceSummary();
  renderReasoningSummary();
  if (state.findings) renderFindingCounts(state.findings.counts);
  if (state.responseActions) {
    renderResponseActionCounts(state.responseActions.counts);
  }
  loadInvestigationSummary().catch(showInvestigationSummaryError);
}

function bindSourceAnalysisActions(investigation, sourceAvailable) {
  const sourceDependent = [
    '#previewHandoffButton',
    '#exportHandoffButton',
    '#openTimelineWorkbenchButton',
    '#openInvestigationReplayButton',
    '#openCaseRelationshipsButton',
    '#browseWorkbenchEntitiesButton',
    '#refreshWorkbenchButton',
    '#browseEvidenceButton',
  ];
  sourceDependent.forEach((selector) => {
    const element = $(selector);
    if (element) element.disabled = !sourceAvailable;
  });
  const button = $('#loadSourceAnalysisButton');
  if (!button) return;
  button.addEventListener('click', () => {
    const current = state.activeInvestigation;
    button.disabled = true;
    const status = $('#sourceAnalysisStatus');
    if (status) status.textContent = 'Loading and validating source analysis...';
    investigationRequest(
      'POST',
      '/api/investigations/' + encodeURIComponent(investigation.investigation_id) + '/source-analysis/load',
      {},
    ).then(async (payload) => {
      if (state.activeInvestigation !== current || !button.isConnected) return;
      current.source_analysis = {
        source_analysis_id: payload.source_analysis_id,
        available: true,
        status: 'available',
      };
      await loadEvidenceSelections();
      if (state.activeInvestigation !== current || !button.isConnected) return;
      renderInvestigations();
      const updated = $('#sourceAnalysisStatus');
      if (updated) {
        const disclosure = updated.closest('details');
        disclosure.open = true;
        disclosure.querySelector('summary').focus();
        updated.textContent = payload.message;
      }
    }).catch((error) => {
      button.disabled = false;
      if (status) status.textContent = error.message;
    });
  });
}

function appendInvestigationReferencePicker(form, title, name, records, identify, describe, selected = []) {
  const details = evidenceElement('details', 'workspace-record summary-disclosure');
  const heading = evidenceElement('summary');
  const fieldset = evidenceElement('fieldset');
  fieldset.append(evidenceElement('legend', '', title));
  const checked = new Set(selected);
  const boxes = records.map((record) => {
    const box = evidenceElement('input');
    box.type = 'checkbox';
    box.name = name;
    box.value = identify(record);
    box.checked = checked.has(box.value);
    const label = evidenceElement('label', 'investigation-reference-option');
    label.append(box, evidenceElement('span', '', describe(record)));
    fieldset.append(label);
    return box;
  });
  const updateCount = () => {
    heading.textContent = `${title} (${boxes.filter((box) => box.checked).length} selected of ${boxes.length})`;
  };
  fieldset.addEventListener('change', updateCount);
  updateCount();
  if (!boxes.length) fieldset.append(evidenceElement('p', 'muted', 'No available references.'));
  details.append(heading, fieldset);
  form.append(details);
}

function mountInvestigationForm(target, form, trigger, submitLabel, fallback, submit) {
  const previous = [...target.childNodes];
  const investigationId = state.activeInvestigation?.investigation?.investigation_id;
  const tab = state.investigationTab;
  cancelWebPanelRequest(target);
  const controls = evidenceElement('div', 'workspace-actions');
  const save = evidenceElement('button', 'primary-button', submitLabel);
  save.type = 'submit';
  const cancel = evidenceElement('button', '', 'Cancel');
  cancel.type = 'button';
  const status = evidenceElement('p', 'muted');
  status.setAttribute('role', 'status');
  controls.append(save, cancel);
  form.append(controls, status);
  target.replaceChildren(form);
  form.querySelector('input:not(:disabled), select:not(:disabled), textarea:not(:disabled)')?.focus();
  cancel.addEventListener('click', () => {
    if (target.isConnected) target.replaceChildren(...previous);
    else form.remove();
    if (trigger?.isConnected) trigger.focus();
    else $(fallback)?.focus();
  });

  const isCurrent = () => state.activeInvestigation?.investigation?.investigation_id === investigationId
    && state.investigationTab === tab;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (save.disabled || !isCurrent()) return;
    const data = new FormData(form);
    save.disabled = cancel.disabled = true;
    form.setAttribute('aria-busy', 'true');
    status.textContent = 'Saving…';
    try {
      if (await submit(data) === false) {
        status.textContent = '';
        return;
      }
      if (isCurrent()) $(fallback)?.focus();
    } catch (error) {
      if (!isCurrent()) return;
      if (!form.isConnected) document.getElementById(target.id)?.append(form);
      status.textContent = error.message;
    } finally {
      save.disabled = cancel.disabled = false;
      form.setAttribute('aria-busy', 'false');
    }
  });
}

function showAnalystForm(mount, trigger, title, fields, submitValues, focusSelector, isRelevant = () => true) {
  if (!mount || mount.querySelector('[aria-busy="true"]')) return;
  const investigationId = state.activeInvestigation?.investigation?.investigation_id;
  const tab = state.investigationTab;
  const responseWorkspace = mount.closest('#responseActionWorkspace');
  const form = evidenceElement('form', 'workspace-record evidence-selection-form');
  form.append(evidenceElement('h4', '', title));
  const inputs = fields.map(({ name, label, value, multiline, options, optional }) => {
    const input = evidenceElement(options ? 'select' : multiline ? 'textarea' : 'input');
    if (multiline) input.rows = 4;
    if (options) {
      for (const [key, text] of options) {
        const option = evidenceElement('option', '', text);
        option.value = key;
        input.append(option);
      }
    }
    input.value = value || '';
    evidenceFormField(form, label, input);
    input.required = !optional;
    return [name, input];
  });
  const actions = evidenceElement('div', 'workspace-actions');
  const save = evidenceElement('button', 'primary-button', 'Save');
  save.type = 'submit';
  const cancel = evidenceElement('button', '', 'Cancel');
  cancel.type = 'button';
  const status = evidenceElement('p', 'muted');
  status.setAttribute('role', 'status');
  actions.append(save, cancel);
  form.append(actions, status);
  mount.replaceChildren(form);
  inputs[0][1].focus();

  cancel.addEventListener('click', () => {
    form.remove();
    if (trigger.isConnected) trigger.focus();
    else if (focusSelector) $(focusSelector)?.focus();
  });
  const isCurrent = () => state.activeInvestigation?.investigation?.investigation_id === investigationId
    && state.investigationTab === tab && isRelevant();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (save.disabled || !isCurrent()) return;
    const empty = inputs.find(([, input]) => input.required && !input.value.trim());
    if (empty) {
      status.textContent = 'Complete all fields before saving.';
      empty[1].focus();
      return;
    }
    const values = Object.fromEntries(inputs.map(([name, input]) => [name, input.value]));
    save.disabled = cancel.disabled = true;
    form.setAttribute('aria-busy', 'true');
    status.textContent = 'Saving…';
    try {
      if (await submitValues(values) === false) {
        if (isCurrent()) status.textContent = '';
        return;
      }
      if (!isCurrent()) return;
      form.remove();
      if (trigger.isConnected) trigger.focus();
      else if (focusSelector) $(focusSelector)?.focus();
    } catch (error) {
      if (!isCurrent()) return;
      if (!form.isConnected) {
        const currentMount = document.getElementById(mount.id)
          || (responseWorkspace && $('#responseActionWorkspace'));
        currentMount?.append(form);
      }
      status.textContent = error.message;
    } finally {
      save.disabled = cancel.disabled = false;
      form.setAttribute('aria-busy', 'false');
    }
  });
}

function bindInvestigationActions(investigation) {
  const bind = (selector, handler) => {
    const element = $(selector);
    if (element) {
      element.addEventListener('click', () => {
        handler().catch((error) => alert(error.message));
      });
    }
  };
  const form = (selector, title, fields, save) => {
    const trigger = $(selector);
    trigger?.addEventListener('click', () => {
      showAnalystForm($('#investigationEditForm'), trigger, title, fields, save, selector);
    });
  };
  form('#assignOwnerButton', 'Assign owner', [
    { name: 'owner', label: 'Owner label', value: investigation.metadata.owner },
  ], (values) => updateActiveInvestigation('/owner', values));
  bind('#clearOwnerButton', () =>
    updateActiveInvestigation('/owner', { owner: null }));
  const transitions = {
    open: [['in_progress', 'In progress'], ['closed', 'Closed']],
    in_progress: [['escalated', 'Escalated'], ['closed', 'Closed']],
    escalated: [['in_progress', 'In progress'], ['closed', 'Closed']],
  };
  form('#changeStatusButton', 'Change investigation status', [
    { name: 'status', label: 'Target status',
      options: [['', 'Choose a status'], ...(transitions[investigation.metadata.status] || [])] },
  ], (values) => updateActiveInvestigation('/status', values));
  bind('#reopenInvestigationButton', () =>
    updateActiveInvestigation('/reopen', {}));
  form('#addAnnotationButton', 'Add annotation', [
    { name: 'annotation_id', label: 'Annotation ID' },
    { name: 'author', label: 'Author label' },
    { name: 'text', label: 'Annotation text', multiline: true },
  ], (values) => updateActiveInvestigation('/annotations', values));
  bind('#deleteInvestigationButton', async () => {
    if (!window.confirm(
      `Delete workspace ${investigation.investigation_id}? Analysis artifacts will remain.`,
    )) return;
    await investigationRequest(
      'DELETE',
      `/api/investigations/${encodeURIComponent(investigation.investigation_id)}`,
      { expected_revision: state.activeInvestigation.revision },
    );
    state.activeInvestigation = null;
    setInvestigationOrigin(null);
    await loadInvestigationSummaries();
    renderInvestigations();
  });
}

function bindAnnotationActions(container, investigation) {
  container.querySelectorAll('[data-edit-annotation]').forEach((button) => {
    button.addEventListener('click', () => {
      const annotation = asArray(investigation.annotations)
        .find((item) => item.annotation_id === button.dataset.editAnnotation);
      showAnalystForm($('#investigationEditForm'), button, 'Edit annotation', [
        { name: 'text', label: 'Annotation text', value: annotation?.body, multiline: true },
      ], (values) => updateActiveInvestigation(
        `/annotations/${encodeURIComponent(button.dataset.editAnnotation)}`, values, 'PUT',
      ), '#addAnnotationButton');
    });
  });
  container.querySelectorAll('[data-delete-annotation]').forEach((button) => {
    button.addEventListener('click', () => {
      if (!window.confirm(
        `Delete annotation ${button.dataset.deleteAnnotation}?`,
      )) return;
      updateActiveInvestigation(
        `/annotations/${encodeURIComponent(button.dataset.deleteAnnotation)}`,
        {},
        'DELETE',
      ).catch((error) => alert(error.message));
    });
  });
}


function appendInvestigationRecords(target, title, records, renderRecord, emptyText, bindRows) {
  const section = evidenceElement('details', 'workspace-record summary-disclosure');
  section.append(evidenceElement('summary', '', `${title} (${records.length})`));
  if (records.length) {
    const list = evidenceElement('div', 'workspace-records');
    section.append(list);
    renderWorkbenchPages(list, records.length, (rows, start, end) => {
      for (const record of records.slice(start, end)) rows.append(renderRecord(record));
      bindRows?.(rows);
    });
  } else {
    section.append(evidenceElement('p', 'muted', emptyText));
  }
  target.append(section);
}

function renderInvestigationNotes(annotations, decisions, investigation) {
  const target = $('#investigationNotes');
  appendInvestigationRecords(target, 'Analyst Annotations', annotations, (annotation) => {
    const row = evidenceElement('article', 'workspace-record');
    const head = evidenceElement('div', 'record-head');
    head.append(
      evidenceElement('strong', 'mono', annotation.annotation_id),
      evidenceElement('span', '', annotation.created_by || 'Unknown'),
      evidenceElement('span', 'muted', annotation.updated_at || annotation.created_at),
    );
    const actions = evidenceElement('div', 'record-actions');
    const edit = evidenceElement('button', '', 'Edit');
    const remove = evidenceElement('button', '', 'Delete');
    edit.type = remove.type = 'button';
    edit.dataset.editAnnotation = annotation.annotation_id;
    remove.dataset.deleteAnnotation = annotation.annotation_id;
    actions.append(edit, remove);
    row.append(head, evidenceElement('p', '', annotation.body), actions);
    return row;
  }, 'No annotations.', (rows) => bindAnnotationActions(rows, investigation));
  appendInvestigationRecords(target, 'Analyst Decisions', decisions, renderWebDecision, 'No analyst decisions.');
}

function handoffBase() {
  const investigationId =
    state.activeInvestigation?.investigation?.investigation_id;
  if (!investigationId) throw new Error('Open an investigation first');
  return `/api/investigations/${encodeURIComponent(investigationId)}/handoff`;
}

function renderHandoffPayload(title, payload) {
  const workspace = $('#handoffWorkspace');
  const status = $('#handoffStatus');
  if (!workspace || !status) return;
  workspace.replaceChildren();
  status.textContent = title;
  const record = evidenceElement('article', 'workspace-record');
  record.appendChild(evidenceElement('h4', null, title));
  Object.entries(payload).forEach(([key, value]) => {
    if (value === null || value === undefined) return;
    const label = key.replaceAll('_', ' ');
    if (Array.isArray(value) || typeof value === 'object') {
      const field = evidenceElement('details', 'workspace-record');
      const suffix = Array.isArray(value) ? ` (${value.length})` : '';
      field.append(evidenceElement('summary', '', label + suffix));
      field.open = Array.isArray(value) && value.length > 0
        && ['warnings', 'missing_required_artifact_keys'].includes(key);
      if (Array.isArray(value) && value.every((item) => item === null || typeof item !== 'object')) {
        const list = evidenceElement('ul');
        value.forEach((item) => list.append(evidenceElement('li', '', item)));
        field.append(value.length ? list : evidenceElement('p', 'muted', 'None'));
      } else {
        field.append(evidenceElement('pre', 'technical-code handoff-structured-value', JSON.stringify(value, null, 2)));
      }
      record.append(field);
      return;
    }
    const row = evidenceElement('div', 'record-head');
    row.append(
      evidenceElement('span', 'muted', label),
      evidenceElement('span', 'handoff-structured-value', value),
    );
    record.appendChild(row);
  });
  workspace.appendChild(record);
}

function renderHandoffPreview(payload) {
  const { findings, response_actions: responseActions, ...summary } = payload;
  renderHandoffPayload('Handoff Preview', summary);
  const workspace = $('#handoffWorkspace');
  if (!workspace) return;
  if (payload.mode === 'offline') {
    const notice = evidenceElement('p', 'warning', '[OFFLINE] Source analysis unavailable. Durable investigation state remains exportable; analysis-derived timeline entries and source artifacts are unavailable.');
    workspace.prepend(notice);
  }
  const section = evidenceElement('details', 'workspace-record');
  section.appendChild(evidenceElement('summary', '', `Analyst Findings (${findings.length})`));
  section.appendChild(evidenceElement(
    'p',
    'muted',
    'Findings are analyst-authored conclusions. Confidence reflects analyst assessment, not machine certainty.',
  ));
  if (!findings.length) {
    section.appendChild(evidenceElement('p', null, 'No analyst-authored findings.'));
  }
  renderHandoffRecords(section, findings, (finding) => {
    const item = evidenceElement('article', 'workspace-record');
    item.appendChild(evidenceElement('strong', null, `${finding.finding_id}: ${finding.title}`));
    item.appendChild(evidenceElement('p', null, `${finding.status} | Analyst confidence: ${finding.confidence}`));
    item.appendChild(evidenceElement('p', null, finding.conclusion));
    item.appendChild(evidenceElement('p', null, `Basis: ${finding.evidence_count} evidence, ${finding.hypothesis_count} hypotheses, ${finding.decision_count} decisions`));
    item.appendChild(evidenceElement('p', 'muted', `Evidence IDs: ${finding.evidence_ids.join(', ') || 'None'}`));
    item.appendChild(evidenceElement('p', 'muted', `Hypothesis IDs: ${finding.hypothesis_ids.join(', ') || 'None'}`));
    item.appendChild(evidenceElement('p', 'muted', `Decision IDs: ${finding.decision_ids.join(', ') || 'None'}`));
    finding.limitations.forEach((value) => {
      item.appendChild(evidenceElement('p', 'muted', `Limitation: ${value}`));
    });
    return item;
  });
  workspace.appendChild(section);
  const actions = evidenceElement('details', 'workspace-record');
  actions.appendChild(evidenceElement('summary', '', `Response Actions (${responseActions.length})`));
  actions.appendChild(evidenceElement('p', 'muted', 'Response Actions record analyst-controlled work and do not represent executed remediation.'));
  if (!responseActions.length) actions.appendChild(evidenceElement('p', null, 'No analyst-controlled Response Actions.'));
  renderHandoffRecords(actions, responseActions, (action) => {
    const item = evidenceElement('article', 'workspace-record');
    item.appendChild(evidenceElement('strong', null, `${action.action_id}: ${action.title}`));
    item.appendChild(evidenceElement('p', null, `${action.status} | ${action.priority} | ${action.action_type}`));
    item.appendChild(evidenceElement('p', null, `Owner: ${action.owner}`));
    item.appendChild(evidenceElement('p', 'muted', `Related Findings: ${action.finding_ids.join(', ')}`));
    item.appendChild(evidenceElement('p', 'muted', `Lifecycle transitions: ${action.transition_count}`));
    return item;
  });
  workspace.appendChild(actions);
}

function renderHandoffRecords(section, records, renderRecord) {
  if (!records.length) return;
  const list = evidenceElement('div', 'workspace-records');
  section.append(list);
  renderWorkbenchPages(list, records.length, (rows, start, end) => {
    for (const record of records.slice(start, end)) rows.append(renderRecord(record));
  });
}

async function handoffGet(action) {
  const response = await fetch(`${handoffBase()}/${action}`, {
    cache: 'no-store',
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(investigationErrorMessage(payload, 'Handoff request failed'));
  }
  return payload;
}

function bindHandoffActions() {
  const workspace = $('#handoffWorkspace');
  const status = $('#handoffStatus');
  const preview = $('#previewHandoffButton');
  const manifest = $('#inspectHandoffManifestButton');
  const validate = $('#validateHandoffButton');
  const exportForm = $('#handoffExportForm');
  const exportButton = $('#exportHandoffButton');
  const controls = [preview, manifest, validate, ...exportForm.querySelectorAll('button, input, select')];
  let running = false;

  async function run(message, read, render) {
    if (running) return;
    running = true;
    const disabledStates = controls.map((element) => element.disabled);
    controls.forEach((element) => { element.disabled = true; });
    try {
      await loadWebPanel(workspace, workspace, status, message, read, render);
    } finally {
      controls.forEach((element, index) => { element.disabled = disabledStates[index]; });
      running = false;
    }
  }

  preview.addEventListener('click', () => run(
    'Loading handoff preview…', () => handoffGet('preview'), renderHandoffPreview,
  ));
  manifest.addEventListener('click', () => run(
    'Loading handoff manifest…', () => handoffGet('manifest'),
    (payload) => renderHandoffPayload('Handoff Manifest', payload),
  ));
  validate.addEventListener('click', () => run(
    'Validating handoff bundle…', () => investigationRequest('POST', `${handoffBase()}/validate`, {}),
    (result) => renderHandoffPayload(result.valid ? 'VALID' : 'INVALID', result),
  ));

  exportForm.addEventListener('submit', (event) => {
    event.preventDefault();
    if (running || exportButton.disabled) return;
    const overwrite = $('#handoffOverwrite').checked;
    const acknowledged = $('#handoffSensitiveAcknowledgement').checked;
    if (!acknowledged) {
      status.textContent = 'Review and acknowledge the sensitive-data warning first.';
      return;
    }
    if (overwrite && !window.confirm(
      'Replace the existing handoff after a new bundle is staged and validated?',
    )) return;

    const payload = {
      output_root: $('#handoffOutputRoot').value || 'handoffs',
      overwrite,
      sensitive_data_acknowledged: acknowledged,
      expected_revision: state.activeInvestigation.revision,
    };
    return run(
      'Exporting handoff bundle…', () => investigationRequest('POST', `${handoffBase()}/export`, payload),
      (result) => renderHandoffPayload('Handoff Exported', result),
    );
  });
}
function evidenceElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = String(text);
  return element;
}

function activeEvidenceBase() {
  const investigationId =
    state.activeInvestigation?.investigation?.investigation_id;
  if (!investigationId) throw new Error('Open an investigation first');
  return `/api/investigations/${encodeURIComponent(investigationId)}/evidence`;
}

async function evidenceGet(path) {
  const response = await fetch(path);
  const payload = await response.json();
  if (!response.ok) {
    const error = new Error(
      investigationErrorMessage(payload, 'Evidence request failed'),
    );
    error.code = payload?.error?.code;
    throw error;
  }
  return payload;
}

async function loadEvidenceSelections() {
  const current = state.activeInvestigation;
  if (!current) return;
  const payload = await evidenceGet(`${activeEvidenceBase()}/selections`);
  if (state.activeInvestigation === current) state.evidenceSelections = payload;
}

function renderEvidenceSummary() {
  const target = $('#evidenceCounts');
  const workspace = $('#evidenceWorkspace');
  if (!target || !workspace) return;
  target.replaceChildren();
  const counts = state.evidenceSelections?.counts || {
    scope: asArray(state.activeInvestigation?.investigation?.evidence_references)
      .filter((item) => item.origin === 'scope').length,
    selected: 0,
    supporting: 0,
    contradicting: 0,
    context: 0,
  };
  [
    ['Scope references', counts.scope],
    ['Selected', counts.selected],
    ['Supporting', counts.supporting],
    ['Contradicting', counts.contradicting],
    ['Context', counts.context],
  ].forEach(([label, value]) => {
    const item = evidenceElement('div', 'evidence-count');
    item.append(
      evidenceElement('span', '', label),
      evidenceElement('strong', '', value),
    );
    target.append(item);
  });
  const filter = $('#evidenceTypeFilter');
  if (filter) filter.value = state.evidenceFilter;
}

function bindEvidenceActions() {
  const browse = $('#browseEvidenceButton');
  const selected = $('#viewSelectedEvidenceButton');
  const filter = $('#evidenceTypeFilter');
  if (browse) browse.addEventListener('click', () => {
    browseEvidence().catch(showEvidenceError);
  });
  if (selected) selected.addEventListener('click', () => {
    showSelectedEvidence().catch(showEvidenceError);
  });
  if (filter) filter.addEventListener('change', () => {
    state.evidenceFilter = filter.value;
    browseEvidence().catch(showEvidenceError);
  });
}

function showEvidenceError(error) {
  const status = $('#evidenceStatus');
  if (status) status.textContent = error.message;
  if (
    error.code === 'analysis_unavailable'
    || error.code === 'analysis_provenance_mismatch'
  ) {
    const availability = $('#evidenceAvailability');
    if (availability) {
      availability.textContent =
        'Source evidence details require the matching completed analysis to be active.';
    }
  }
}

async function browseEvidence() {
  const target = $('#evidenceWorkspace');
  if (!target) return;
  const status = $('#evidenceStatus');
  const query = encodeURIComponent(state.evidenceFilter || 'all');
  return loadWebPanel(target, target, status, 'Loading evidence candidates…',
    () => evidenceGet(`${activeEvidenceBase()}/candidates?type=${query}`),
    (payload) => renderEvidenceCandidates(target, status, payload), { propagateError: true });
}

function renderEvidenceCandidates(target, status, payload) {
  const candidates = asArray(payload.candidates);
  state.evidenceCandidates = candidates;
  status.textContent = candidates.length
    ? `${candidates.length} case-scoped candidates`
    : 'No evidence candidates match this filter.';
  if (!candidates.length) {
    target.replaceChildren();
    return;
  }
  renderWorkbenchPages(target, candidates.length, (rows, start, end, restore) => {
    for (const candidate of candidates.slice(start, end)) {
      rows.append(renderEvidenceCandidate(candidate, restore));
    }
  });
}

function renderEvidenceCandidate(candidate, restore) {
  const row = evidenceElement('article', 'workspace-record evidence-candidate');
  const head = evidenceElement('div', 'record-head');
  head.append(
    evidenceElement('span', 'pill', candidate.evidence_type),
    evidenceElement('strong', '', candidate.title),
    evidenceElement('span', 'mono muted', candidate.timestamp || 'Unknown'),
  );
  row.append(head);
  if (asArray(candidate.sensitive_fields).length) {
    row.append(evidenceElement('div', 'evidence-warning', 'Sensitive fields present'));
  }
  const actions = evidenceElement('div', 'record-actions');
  const inspect = evidenceElement('button', '', 'Inspect');
  inspect.type = 'button';
  inspect.addEventListener('click', () => {
    inspectEvidence(candidate.evidence_id, false, '#evidenceWorkspace', () => restore(inspect))
      .catch(showEvidenceError);
  });
  const select = evidenceElement('button', '', 'Select');
  select.type = 'button';
  select.disabled = !candidate.selectable;
  select.addEventListener('click', () => {
    showEvidenceSelectionForm(select, {
      id: candidate.evidence_id,
      title: candidate.title || candidate.evidence_id,
    });
  });
  actions.append(inspect, select);
  row.append(actions);
  return row;
}

async function inspectEvidence(
  evidenceId,
  includeSensitive,
  targetSelector = '#evidenceWorkspace',
  onBack = null,
  backLabel = 'Back to candidates',
) {
  if (!/^evidence-[a-f0-9]+$/.test(evidenceId)) {
    throw new Error('Invalid evidence identifier');
  }
  const target = $(targetSelector);
  if (!target) return false;
  const suffix = includeSensitive ? '?include_sensitive=true' : '';
  const status = $(targetSelector === '#evidenceWorkspace' ? '#evidenceStatus' : '#workbenchStatus');
  return loadWebPanel(target, target, status, 'Loading evidence details…',
    () => evidenceGet(`${activeEvidenceBase()}/candidates/${encodeURIComponent(evidenceId)}${suffix}`),
    (payload) => renderEvidenceDetails(payload, targetSelector, onBack, backLabel), { propagateError: true });
}

function renderEvidenceDetails(payload, targetSelector = '#evidenceWorkspace',
  onBack = null, backLabel = 'Back to candidates') {
  const target = $(targetSelector);
  if (!target) return;
  target.replaceChildren();
  if (onBack) {
    const back = evidenceElement('button', '', backLabel);
    back.type = 'button';
    back.addEventListener('click', onBack);
    target.append(back);
    back.focus();
  }
  const candidate = payload.candidate;
  const panel = evidenceElement('article', 'workspace-record evidence-detail');
  panel.append(
    evidenceElement('h4', '', candidate.title),
    evidenceElement('div', 'mono muted', candidate.evidence_id),
    evidenceElement('p', '', candidate.summary),
  );
  const metadata = evidenceElement('div', 'evidence-detail-grid');
  [
    ['Type', candidate.evidence_type],
    ['Timestamp', candidate.timestamp || 'Unknown'],
    ['Source', candidate.source_id],
    ['Cases', asArray(candidate.case_ids).join(', ') || 'None'],
    ['Rule', candidate.rule_id || 'None'],
    ['ATT&CK tactic', candidate.tactic || 'None'],
    ['ATT&CK technique', candidate.technique || 'None'],
    ['Entities', asArray(candidate.entities).join(', ') || 'None'],
    ['Limitation', candidate.limitation_reason || 'None'],
  ].forEach(([label, value]) => {
    const item = evidenceElement('div', '');
    item.append(
      evidenceElement('span', '', label),
      evidenceElement('strong', '', value),
    );
    metadata.append(item);
  });
  panel.append(metadata);
  const fields = evidenceElement('div', 'workspace-records');
  asArray(payload.details?.fields).forEach((field) => {
    const item = evidenceElement('div', 'evidence-field');
    item.append(evidenceElement('strong', '', field.field_name));
    item.append(evidenceElement(
      'div',
      field.sensitive ? 'evidence-warning' : 'mono',
      field.value_hidden ? '[hidden - reveal required]' : field.value,
    ));
    const provenance = field.provenance || {};
    item.append(evidenceElement(
      'div',
      'muted',
      `Source ${provenance.source_type}:${provenance.source_id} field ${provenance.source_field} | ${provenance.source_kind} | Normalized: ${provenance.normalized ? 'yes' : 'no'} | Sensitive: ${field.sensitive ? 'yes' : 'no'}`,
    ));
    fields.append(item);
  });
  panel.append(fields);
  if (asArray(candidate.sensitive_fields).length) {
    panel.append(evidenceElement(
      'div',
      'evidence-warning',
      'Sensitive values may remain in browser history, developer tools, or screen captures.',
    ));
    const toggle = evidenceElement(
      'button',
      '',
      payload.sensitive_values_included ? 'Hide Sensitive Values' : 'Reveal Sensitive Values',
    );
    toggle.type = 'button';
    toggle.addEventListener('click', () => {
      if (
        !payload.sensitive_values_included
        && !window.confirm('Reveal bounded sensitive evidence values?')
      ) return;
      inspectEvidence(
        candidate.evidence_id,
        !payload.sensitive_values_included,
        targetSelector,
        onBack,
        backLabel,
      ).catch(
        ['#workbenchContent', '#workbenchPivotContent'].includes(targetSelector) ? showQueryError : showEvidenceError,
      );
    });
    panel.append(toggle);
  }
  const select = evidenceElement('button', 'primary-button', 'Select Evidence');
  select.type = 'button';
  select.disabled = !candidate.selectable;
  select.addEventListener('click', () => {
    showEvidenceSelectionForm(select, {
      id: candidate.evidence_id,
      title: candidate.title || candidate.evidence_id,
    });
  });
  panel.append(select);
  target.append(panel);
}

function evidenceFormField(form, label, input) {
  const field = evidenceElement('label', 'workbench-filter', label);
  input.required = true;
  field.append(input);
  form.append(field);
}

function showEvidenceSelectionForm(trigger, { id, title, reference = null }) {
  const workspace = trigger.closest('#evidenceWorkspace, #workbenchContent, #workbenchPivotContent');
  if (!workspace) return;
  const existing = $('.evidence-selection-form');
  if (existing?.getAttribute('aria-busy') === 'true') return;
  existing?.remove();
  const investigationId = state.activeInvestigation.investigation.investigation_id;
  const tab = state.investigationTab;
  const draft = state.evidenceDraft?.id === id ? state.evidenceDraft : null;

  const form = evidenceElement('form', 'workspace-record evidence-selection-form');
  form.append(evidenceElement('h4', '', reference ? 'Update evidence selection' : 'Select evidence'));
  form.append(evidenceElement('p', '', title));
  const classification = evidenceElement('select');
  for (const value of ['supporting', 'contradicting', 'context']) {
    const option = evidenceElement('option', '', value[0].toUpperCase() + value.slice(1));
    option.value = value;
    classification.append(option);
  }
  classification.value = draft?.classification || reference?.classification || 'supporting';
  evidenceFormField(form, 'Classification', classification);

  const rationale = evidenceElement('textarea');
  rationale.rows = 4;
  rationale.value = draft?.rationale ?? reference?.rationale ?? '';
  evidenceFormField(form, 'Analyst rationale', rationale);
  const author = evidenceElement('input');
  author.type = 'text';
  author.value = draft?.author ?? reference?.selected_by ?? '';
  evidenceFormField(form, 'Author label', author);

  const status = evidenceElement('p', 'muted');
  status.setAttribute('role', 'status');
  const actions = evidenceElement('div', 'workspace-actions');
  const save = evidenceElement('button', 'primary-button', reference ? 'Save changes' : 'Save selection');
  save.type = 'submit';
  const cancel = evidenceElement('button', '', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => {
    if (state.evidenceDraft?.id === id) state.evidenceDraft = null;
    form.remove();
    if (trigger.isConnected) trigger.focus();
    else $('#viewSelectedEvidenceButton')?.focus();
  });
  actions.append(save, cancel);
  form.append(actions, status);
  trigger.closest('.workspace-record')?.append(form);
  if (!form.isConnected) workspace.append(form);
  classification.focus();

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (save.disabled) return;
    const fields = { classification: classification.value, rationale: rationale.value.trim(), author: author.value.trim() };
    if (!fields.rationale || !fields.author) {
      status.textContent = 'Enter a rationale and author label.';
      (fields.rationale ? author : rationale).focus();
      return;
    }
    if (!reference && !window.confirm(
      'Save this analyst classification and rationale? Classification is not machine certainty.',
    )) return;

    if (state.activeInvestigation?.investigation?.investigation_id !== investigationId) return;
    state.evidenceDraft = { id, ...fields };
    save.disabled = cancel.disabled = true;
    form.setAttribute('aria-busy', 'true');
    status.textContent = 'Saving evidence selection…';
    try {
      const path = `${activeEvidenceBase()}/selections${reference ? '/' + encodeURIComponent(id) : ''}`;
      const payload = {
        ...fields,
        expected_revision: state.activeInvestigation.revision,
        ...(reference ? {} : { evidence_id: id }),
      };
      const updated = await investigationRequest(reference ? 'PUT' : 'POST', path, payload);
      if (state.activeInvestigation?.investigation?.investigation_id !== investigationId) return;
      const stillInContext = form.isConnected && state.investigationTab === tab;
      state.activeInvestigation = updated;
      state.evidenceDraft = null;
      await loadEvidenceSelections();
      await loadInvestigationSummaries();
      if (state.activeInvestigation !== updated) return;
      renderInvestigations();
      if (reference && stillInContext && state.investigationTab === tab) await showSelectedEvidence();
      if (state.activeInvestigation !== updated || !stillInContext || state.investigationTab !== tab) return;
      const message = $(tab === 'timeline' ? '#workbenchStatus' : '#evidenceStatus');
      if (message) message.textContent = reference ? 'Evidence selection updated.' : 'Evidence selected.';
      $(tab === 'timeline' ? '#investigationTimelineTool' : '#viewSelectedEvidenceButton')?.focus();
    } catch (error) {
      if (state.activeInvestigation?.investigation?.investigation_id !== investigationId
        || state.investigationTab !== tab) return;
      if (!form.isConnected) document.getElementById(workspace.id)?.append(form);
      status.textContent = error.message;
      if (form.isConnected) rationale.focus();
    } finally {
      save.disabled = cancel.disabled = false;
      form.setAttribute('aria-busy', 'false');
    }
  });
}

async function showSelectedEvidence() {
  await loadEvidenceSelections();
  await loadReasoning();
  await loadFindings();
  await loadResponseActions();
  renderInvestigations();
  const target = $('#evidenceWorkspace');
  if (!target) return;
  const scopeReferences = asArray(state.evidenceSelections.scope_references);
  const references = asArray(state.evidenceSelections.analyst_selections);
  const scope = evidenceElement('details', 'scope-evidence');
  scope.append(evidenceElement('summary', '', `Investigation Scope References (${scopeReferences.length})`));
  const scopeRows = evidenceElement('div', 'workspace-records');
  scopeRows.append(evidenceElement('p', 'muted', 'These references define the investigation’s case scope.'));
  scopeReferences.forEach((reference) => {
    scopeRows.append(evidenceElement('div', 'workspace-record', `${reference.source_type}: ${reference.source_id}`));
  });
  if (!scopeReferences.length) scopeRows.append(evidenceElement('p', 'muted', 'No scope references.'));
  scope.append(scopeRows);

  const heading = evidenceElement('h4', '', `Analyst-Selected Evidence (${references.length})`);
  const selected = evidenceElement('div', 'workspace-records selected-evidence');
  target.replaceChildren(heading, selected, scope);
  if (!references.length) {
    selected.append(evidenceElement('p', 'muted', 'No analyst-selected evidence.'));
    return;
  }
  renderWorkbenchPages(selected, references.length, (rows, start, end, restore) => {
    for (const reference of references.slice(start, end)) {
      rows.append(renderSelectedEvidenceRow(reference, (trigger) => {
        target.replaceChildren(heading, selected, scope);
        restore(trigger);
      }));
    }
  });
}

function renderSelectedEvidenceRow(reference, restore) {
  const row = evidenceElement('article', 'workspace-record');
  row.append(
    evidenceElement('strong', '', `${reference.evidence_type}: ${reference.source_id}`),
    evidenceElement('span', 'pill', reference.classification),
    evidenceElement('p', '', reference.rationale),
    evidenceElement('div', 'muted', `${reference.selected_by} | ${reference.selected_at}`),
  );
  if (asArray(reference.provenance_fields).some(
    (name) => ['command_line', 'message', 'raw_message'].includes(name),
  )) {
    row.append(evidenceElement('div', 'evidence-warning', 'Contains sensitive fields'));
  }
  const actions = evidenceElement('div', 'record-actions');
  [
    ['Inspect', (trigger) => inspectEvidence(
      reference.reference_id, false, '#evidenceWorkspace',
      () => restore(trigger), 'Back to selected evidence',
    )],
    ['Update', async (trigger) => showEvidenceSelectionForm(trigger, {
      id: reference.reference_id, title: reference.source_id, reference,
    })],
    ['Remove', () => removeEvidenceSelection(reference)],
  ].forEach(([label, handler]) => {
    const button = evidenceElement('button', '', label);
    button.type = 'button';
    button.addEventListener('click', () => handler(button).catch(showEvidenceError));
    actions.append(button);
  });
  row.append(actions);
  return row;
}

async function removeEvidenceSelection(reference) {
  if (!window.confirm(
    `Remove selected evidence ${reference.reference_id}? Referenced evidence cannot be removed.`,
  )) return;
  const updated = await investigationRequest(
    'DELETE',
    `${activeEvidenceBase()}/selections/${encodeURIComponent(reference.reference_id)}`,
    { expected_revision: state.activeInvestigation.revision },
  );
  state.activeInvestigation = updated;
  await loadEvidenceSelections();
  await loadInvestigationSummaries();
  renderInvestigations();
  await showSelectedEvidence();
}



function activeReasoningBase() {
  const investigationId =
    state.activeInvestigation?.investigation?.investigation_id;
  if (!investigationId) throw new Error('Open an investigation first');
  return `/api/investigations/${encodeURIComponent(investigationId)}`;
}

async function reasoningGet(path) {
  const response = await fetch(path, { cache: 'no-store' });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(
      investigationErrorMessage(payload, 'Reasoning request failed'),
    );
  }
  return payload;
}

async function loadReasoning() {
  const current = state.activeInvestigation;
  if (!current) return;
  const payload = await reasoningGet(`${activeReasoningBase()}/reasoning`);
  if (state.activeInvestigation === current) state.reasoningSummary = payload;
}

function renderReasoningSummary() {
  const target = $('#reasoningCounts');
  if (!target) return;
  target.replaceChildren();
  const summary = state.reasoningSummary || {
    total_hypotheses: 0,
    open: 0,
    supported: 0,
    rejected: 0,
    inconclusive: 0,
    total_decisions: 0,
  };
  [
    ['Hypotheses', summary.total_hypotheses],
    ['Open', summary.open],
    ['Supported', summary.supported],
    ['Rejected', summary.rejected],
    ['Inconclusive', summary.inconclusive],
    ['Decisions', summary.total_decisions],
  ].forEach(([label, value]) => {
    const item = evidenceElement('div', 'evidence-count');
    item.append(
      evidenceElement('span', '', label),
      evidenceElement('strong', '', value),
    );
    target.append(item);
  });
}

async function refreshReasoning(updated) {
  if (updated?.investigation) state.activeInvestigation = updated;
  await loadReasoning();
  await loadEvidenceSelections();
  await loadInvestigationSummaries();
  renderInvestigations();
}

function showReasoningError(error) {
  const status = $('#reasoningStatus');
  if (status) {
    status.textContent = error.message.includes('another session')
      ? `${error.message} Draft values remain available in this browser session.`
      : error.message;
  }
}

function compatibleReasoningEvidence(classification, excluded = []) {
  const excludedIds = new Set(excluded);
  return asArray(
    state.evidenceSelections?.analyst_selections
      || state.activeInvestigation?.investigation?.evidence_references,
  )
    .filter((item) => (
      item.origin === 'analyst_selection'
      && item.classification === classification
      && !excludedIds.has(item.reference_id)
    ))
    .sort((left, right) => left.reference_id.localeCompare(right.reference_id));
}

function reasoningReferenceField(name, label, items, optional = false) {
  return {
    name, label, optional,
    options: [
      ['', optional ? 'None' : 'Choose a record'],
      ...items.map((item) => {
        const id = item.hypothesis_id || item.reference_id;
        return [id, id];
      }),
    ],
  };
}

function showReasoningForm(trigger, title, fields, submit, fallback = '#viewHypothesesButton') {
  showAnalystForm($('#reasoningEditForm'), trigger, title, fields, submit, fallback);
}

async function saveReasoning(method, path, values, showResult, confirmation) {
  if (confirmation && !window.confirm(confirmation)) return false;
  const current = state.activeInvestigation;
  const tab = state.investigationTab;
  const updated = await investigationRequest(method, `${activeReasoningBase()}${path}`, {
    ...values, expected_revision: current.revision,
  });
  if (state.activeInvestigation !== current) return false;
  await refreshReasoning(updated);
  if (state.activeInvestigation === updated && state.investigationTab === tab) await showResult();
  return true;
}

function createWebHypothesis(trigger) {
  showReasoningForm(trigger, 'Create hypothesis', [
    { name: 'hypothesis_id', label: 'Hypothesis ID' },
    { name: 'statement', label: 'Analyst hypothesis statement', multiline: true },
    { name: 'author', label: 'Analyst author label' },
    reasoningReferenceField('supporting', 'Supporting evidence', compatibleReasoningEvidence('supporting'), true),
    reasoningReferenceField('contradicting', 'Contradicting evidence', compatibleReasoningEvidence('contradicting'), true),
  ], ({ hypothesis_id, statement, author, supporting, contradicting }) => saveReasoning(
    'POST', '/hypotheses', {
      hypothesis_id, statement, author,
      supporting_evidence_ids: supporting ? [supporting] : [],
      contradicting_evidence_ids: contradicting ? [contradicting] : [],
    }, () => showWebHypothesis(hypothesis_id),
    'Create this analyst-authored hypothesis? It is not a machine conclusion.',
  ), '#createHypothesisButton');
}

async function listWebHypotheses() {
  const target = $('#reasoningWorkspace');
  const payload = await reasoningGet(`${activeReasoningBase()}/hypotheses`);
  if (!target?.isConnected) return;
  const hypotheses = asArray(payload.hypotheses);
  if (!hypotheses.length) {
    target.replaceChildren(evidenceElement('p', 'muted', 'No analyst-authored hypotheses.'));
    return;
  }
  renderWorkbenchPages(target, hypotheses.length, (rows, start, end, restore) => {
    for (const hypothesis of hypotheses.slice(start, end)) {
      rows.append(renderHypothesisListRow(hypothesis, restore));
    }
  });
}

function renderHypothesisListRow(hypothesis, restore) {
  const row = evidenceElement('article', 'workspace-record');
  const head = evidenceElement('div', 'record-head');
  head.append(
    evidenceElement('strong', 'mono', hypothesis.hypothesis_id),
    evidenceElement('span', 'pill', hypothesis.state),
    evidenceElement('span', 'muted', hypothesis.author || 'Unknown'),
  );
  row.append(
    head,
    evidenceElement('p', '', hypothesis.statement),
    evidenceElement(
      'div',
      'muted',
      `Updated ${hypothesis.updated_at || 'Unknown'} | Supporting ${hypothesis.supporting_evidence_count} | Contradicting ${hypothesis.contradicting_evidence_count}`,
    ),
  );
  const open = evidenceElement('button', '', 'Open');
  open.type = 'button';
  open.addEventListener('click', () => {
    showWebHypothesis(hypothesis.hypothesis_id, () => restore(open)).catch(showReasoningError);
  });
  row.append(open);
  return row;
}

function renderReasoningEvidence(reference, relationship, hypothesisId) {
  const row = evidenceElement('article', 'workspace-record');
  row.append(
    evidenceElement('strong', 'mono', reference.reference_id),
    evidenceElement(
      'div',
      '',
      `${reference.evidence_type || reference.source_type} | ${reference.classification}`,
    ),
    evidenceElement('p', '', reference.rationale || 'No rationale'),
    evidenceElement('div', 'muted', `Source: ${reference.source_id}`),
    evidenceElement(
      'div',
      'evidence-warning',
      'Evidence metadata and source values may be sensitive.',
    ),
  );
  const remove = evidenceElement('button', '', 'Remove from Hypothesis');
  remove.type = 'button';
  remove.addEventListener('click', () => {
    removeWebHypothesisEvidence(
      hypothesisId,
      relationship,
      reference.reference_id,
    ).catch(showReasoningError);
  });
  row.append(remove);
  return row;
}

function openReasoningDetail(target, onBack, label) {
  target.replaceChildren();
  if (!onBack) return;
  const back = evidenceElement('button', '', label);
  back.type = 'button';
  back.addEventListener('click', onBack);
  target.append(back);
  back.focus();
}

async function showWebHypothesis(hypothesisId, onBack = null, backLabel = 'Back to hypotheses') {
  const target = $('#reasoningWorkspace');
  const payload = await reasoningGet(
    `${activeReasoningBase()}/hypotheses/${encodeURIComponent(hypothesisId)}`,
  );
  if (!target?.isConnected) return;
  openReasoningDetail(target, onBack, backLabel);
  const hypothesis = payload.hypothesis;
  const detail = evidenceElement('article', 'workspace-record reasoning-detail');
  detail.append(
    evidenceElement('h4', '', hypothesis.statement),
    evidenceElement('div', 'mono muted', hypothesis.hypothesis_id),
    evidenceElement('span', 'pill', hypothesis.state),
    evidenceElement('div', '', `Author: ${hypothesis.author || 'Unknown'}`),
    evidenceElement(
      'div',
      'muted',
      `Created ${hypothesis.created_at || 'Unknown'} | Updated ${hypothesis.updated_at || 'Unknown'}`,
    ),
  );
  const actions = evidenceElement('div', 'record-actions');
  if (hypothesis.state === 'open') {
    const edit = evidenceElement('button', '', 'Edit Statement');
    edit.type = 'button';
    edit.addEventListener('click', () => {
      editWebHypothesis(hypothesis, edit);
    });
    actions.append(edit);
    const assess = evidenceElement('button', 'primary-button', 'Assess');
    assess.type = 'button';
    assess.addEventListener('click', () => {
      assessWebHypothesis(hypothesis, assess);
    });
    actions.append(assess);
  } else {
    const reopen = evidenceElement('button', '', 'Reopen');
    reopen.type = 'button';
    reopen.addEventListener('click', () => {
      reopenWebHypothesis(hypothesis, reopen);
    });
    actions.append(reopen);
  }
  [
    ['supporting', hypothesis.supporting_evidence_reference_ids],
    ['contradicting', hypothesis.contradicting_evidence_reference_ids],
  ].forEach(([relationship, ids]) => {
    const add = evidenceElement('button', '', `Add ${relationship} evidence`);
    add.type = 'button';
    add.addEventListener('click', () => {
      addWebHypothesisEvidence(hypothesis, relationship, add);
    });
    actions.append(add);
  });
  detail.append(actions);
  target.append(detail);
  appendInvestigationRecords(
    target, 'Supporting Evidence', asArray(payload.supporting_evidence),
    (item) => renderReasoningEvidence(item, 'supporting', hypothesisId), 'No supporting evidence linked.',
  );
  appendInvestigationRecords(
    target, 'Contradicting Evidence', asArray(payload.contradicting_evidence),
    (item) => renderReasoningEvidence(item, 'contradicting', hypothesisId), 'No contradicting evidence linked.',
  );
  appendInvestigationRecords(
    target, 'Append-only Assessment History', asArray(payload.related_decisions),
    renderWebDecision, 'No assessments recorded.',
  );
  if (!payload.source_details_available) {
    target.append(evidenceElement(
      'div',
      'muted',
      'Persisted reasoning remains available. Source details require the matching active analysis in the evidence workspace.',
    ));
  }
}

function editWebHypothesis(hypothesis, trigger) {
  showReasoningForm(trigger, 'Edit hypothesis statement', [
    { name: 'statement', label: 'Hypothesis statement', value: hypothesis.statement, multiline: true },
  ], (values) => saveReasoning(
    'PUT', `/hypotheses/${encodeURIComponent(hypothesis.hypothesis_id)}`, values,
    () => showWebHypothesis(hypothesis.hypothesis_id),
  ));
}

function addWebHypothesisEvidence(hypothesis, relationship, trigger) {
  const excluded = [
    ...asArray(hypothesis.supporting_evidence_reference_ids),
    ...asArray(hypothesis.contradicting_evidence_reference_ids),
  ];
  const evidence = compatibleReasoningEvidence(relationship, excluded);
  if (!evidence.length) {
    showReasoningError(new Error(`No unlinked ${relationship} evidence is available.`));
    return;
  }
  showReasoningForm(trigger, `Add ${relationship} evidence`, [
    reasoningReferenceField('evidence_id', 'Analyst-selected evidence', evidence),
  ], (values) => saveReasoning(
    'POST', `/hypotheses/${encodeURIComponent(hypothesis.hypothesis_id)}/${relationship}-evidence`,
    values, () => showWebHypothesis(hypothesis.hypothesis_id),
  ));
}

async function removeWebHypothesisEvidence(
  hypothesisId,
  relationship,
  evidenceId,
) {
  if (!window.confirm(
    'Remove only this hypothesis relationship? Selected evidence will remain.',
  )) return;
  const updated = await investigationRequest(
    'DELETE',
    `${activeReasoningBase()}/hypotheses/${encodeURIComponent(hypothesisId)}/${relationship}-evidence/${encodeURIComponent(evidenceId)}`,
    { expected_revision: state.activeInvestigation.revision },
  );
  await refreshReasoning(updated);
  await showWebHypothesis(hypothesisId);
}

function assessWebHypothesis(hypothesis, trigger) {
  showReasoningForm(trigger, 'Assess hypothesis', [
    { name: 'state', label: 'Assessment', value: 'inconclusive',
      options: [['supported', 'Supported'], ['rejected', 'Rejected'], ['inconclusive', 'Inconclusive']] },
    { name: 'decision_id', label: 'Assessment decision ID' },
    { name: 'rationale', label: 'Assessment rationale', multiline: true },
    { name: 'author', label: 'Analyst author label' },
  ], (values) => saveReasoning(
    'POST', `/hypotheses/${encodeURIComponent(hypothesis.hypothesis_id)}/assess`, values,
    () => showWebHypothesis(hypothesis.hypothesis_id),
    'This records an analyst assessment. It does not verify the hypothesis as objective fact.',
  ));
}

function reopenWebHypothesis(hypothesis, trigger) {
  showReasoningForm(trigger, 'Reopen hypothesis', [
    { name: 'decision_id', label: 'Reopening decision ID' },
    { name: 'rationale', label: 'Rationale for reopening', multiline: true },
    { name: 'author', label: 'Analyst author label' },
  ], (values) => saveReasoning(
    'POST', `/hypotheses/${encodeURIComponent(hypothesis.hypothesis_id)}/reopen`, values,
    () => showWebHypothesis(hypothesis.hypothesis_id), 'Reopen for further investigation?',
  ));
}

function renderWebDecision(decision) {
  const row = evidenceElement('article', 'workspace-record');
  row.append(
    evidenceElement('strong', 'mono', decision.decision_id),
    evidenceElement('span', 'pill', decision.decision_type),
    evidenceElement('div', '', `Outcome: ${decision.outcome}`),
    evidenceElement('p', '', decision.rationale),
    evidenceElement(
      'div',
      'muted',
      `${decision.decided_by || decision.author || 'Unknown'} | ${decision.decided_at || 'Unknown'}`,
    ),
    evidenceElement(
      'div',
      'mono muted',
      `Hypotheses: ${asArray(decision.hypothesis_ids).join(', ') || 'None'} | Evidence: ${asArray(decision.evidence_reference_ids).join(', ') || 'None'}`,
    ),
  );
  return row;
}

async function listWebDecisions() {
  const target = $('#reasoningWorkspace');
  const payload = await reasoningGet(`${activeReasoningBase()}/reasoning/decisions`);
  if (!target?.isConnected) return;
  const decisions = asArray(payload.decisions);
  if (!decisions.length) {
    target.replaceChildren(evidenceElement('p', 'muted', 'No analyst decisions.'));
    return;
  }
  renderWorkbenchPages(target, decisions.length, (rows, start, end, restore) => {
    for (const decision of decisions.slice(start, end)) {
      rows.append(renderDecisionListRow(decision, restore));
    }
  });
}

function renderDecisionListRow(summary, restore) {
  const row = evidenceElement("article", "workspace-record");
  row.append(
    evidenceElement("strong", "mono", summary.decision_id),
    evidenceElement("span", "pill", summary.decision_type),
    evidenceElement("div", "", "Outcome: " + summary.outcome),
    evidenceElement("p", "", summary.rationale_summary),
    evidenceElement("div", "muted", (summary.author || "Unknown") + " | " + (summary.decided_at || "Unknown")),
    evidenceElement("div", "muted", "Hypotheses: " + summary.related_hypothesis_count + " | Evidence: " + summary.related_evidence_count),
  );
  const details = evidenceElement("button", "", "View Details");
  details.type = 'button';
  details.addEventListener('click', () => {
    showQueryDecision(summary.decision_id, () => restore(details)).catch(showReasoningError);
  });
  row.append(details);
  return row;
}

function recordWebDecision(trigger) {
  const hypotheses = [...asArray(state.activeInvestigation.investigation.hypotheses)]
    .sort((left, right) => left.hypothesis_id.localeCompare(right.hypothesis_id));
  showReasoningForm(trigger, 'Record decision', [
    { name: 'decision_id', label: 'Decision ID' },
    { name: 'decision_type', label: 'Decision type', value: 'escalation', options: [
      ['escalation', 'Escalation'], ['containment_recommendation', 'Containment recommendation'],
      ['closure_rationale', 'Closure rationale'], ['investigative_conclusion', 'Investigative conclusion'],
    ] },
    { name: 'rationale', label: 'Decision rationale', multiline: true },
    { name: 'author', label: 'Analyst author label' },
    reasoningReferenceField('hypothesis_id', 'Related hypothesis', hypotheses, true),
    reasoningReferenceField('evidence_id', 'Related evidence', asArray(state.evidenceSelections?.analyst_selections), true),
  ], ({ hypothesis_id, evidence_id, ...values }) => saveReasoning(
    'POST', '/reasoning/decisions', {
      ...values,
      hypothesis_ids: hypothesis_id ? [hypothesis_id] : [],
      evidence_reference_ids: evidence_id ? [evidence_id] : [],
    }, listWebDecisions, 'A recorded decision documents analyst reasoning. It does not perform response actions.',
  ), '#recordReasoningDecisionButton');
}

function bindReasoningActions() {
  const actions = [
    ['#viewHypothesesButton', listWebHypotheses],
    ['#createHypothesisButton', createWebHypothesis],
    ['#viewReasoningDecisionsButton', listWebDecisions],
    ['#recordReasoningDecisionButton', recordWebDecision],
  ];
  actions.forEach(([selector, handler]) => {
    const button = $(selector);
    if (button) {
      button.addEventListener('click', async () => {
        try {
          await handler(button);
        } catch (error) {
          showReasoningError(error);
        }
      });
    }
  });
}
