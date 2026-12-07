const workbenchPageSize = 15;
const latestWebRequests = new WeakMap();

async function loadWebPanel(scope, target, status, loadingMessage, read, apply, { propagateError = false } = {}) {
  const previous = latestWebRequests.get(scope);
  if (previous?.status && previous.status !== status) previous.status.textContent = '';
  const request = { status };
  latestWebRequests.set(scope, request);
  const isCurrent = () => latestWebRequests.get(scope) === request && (!target || target.isConnected);
  target?.setAttribute('aria-busy', 'true');
  if (status) status.textContent = loadingMessage;
  try {
    const payload = await read();
    if (!isCurrent()) return false;
    if (status) status.textContent = '';
    apply(payload);
    return true;
  } catch (error) {
    if (!isCurrent()) return false;
    if (status) status.textContent = error.message;
    if (!status || propagateError) throw error;
    return false;
  } finally {
    if (isCurrent()) {
      latestWebRequests.delete(scope);
      target?.setAttribute('aria-busy', 'false');
    }
  }
}

function cancelWebPanelRequest(target) {
  const pending = latestWebRequests.get(target);
  if (!pending) return;
  latestWebRequests.delete(target);
  target.setAttribute('aria-busy', 'false');
  if (pending.status) pending.status.textContent = '';
}

function matchesWorkspaceSearch(query, ...fields) {
  const terms = String(query || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
  const searchable = fields.filter((value) => value != null).join(' ').toLowerCase();
  return terms.every((term) => searchable.includes(term));
}

const queryWorkbench = { filters: {}, revision: null };
const queryFilterFields = [
  ['start_time', 'Start time'], ['end_time', 'End time'],
  ['entry_type', 'Entry type'], ['host', 'Host'], ['user', 'User'],
  ['ip', 'IP'], ['process', 'Process'], ['source_file', 'Source file'], ['rule_id', 'Rule ID'],
  ['attack_tactic', 'ATT&CK tactic'],
  ['attack_technique', 'ATT&CK technique'], ['severity', 'Severity'],
  ['evidence_classification', 'Evidence classification'],
  ['hypothesis_id', 'Hypothesis ID'], ['case_id', 'Case ID'],
];
const queryControlledFilters = {
  entry_type: [
    'event', 'alert', 'case', 'reconstruction_step',
    'analyst_evidence_selection', 'hypothesis_created',
    'hypothesis_assessed', 'hypothesis_reopened',
    'analyst_decision', 'annotation',
  ],
  severity: ['critical', 'high', 'medium', 'low'],
  evidence_classification: ['supporting', 'contradicting', 'context'],
};

function queryNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function queryBase() {
  const id = state.activeInvestigation?.investigation?.investigation_id;
  if (!id) throw new Error('Open an investigation first');
  return `/api/investigations/${encodeURIComponent(id)}`;
}

async function queryGet(path) {
  const current = state.activeInvestigation;
  const warning = $('#workbenchStaleWarning');
  const response = await fetch(path, { cache: 'no-store' });
  const payload = await response.json();
  if (!response.ok) {
    const error = new Error(
      investigationErrorMessage(payload, 'Timeline and pivot workbench unavailable'),
    );
    error.code = payload?.error?.code;
    throw error;
  }
  if (state.activeInvestigation === current && warning?.isConnected) {
    queryWorkbench.revision = payload.revision;
    warning.textContent = payload.revision !== current?.revision
      ? 'Workbench data may be stale. Refresh to use the latest investigation revision.'
      : '';
  }
  return payload;
}

function showQueryError(error) {
  const status = $('#workbenchStatus');
  if (!status) return;
  status.textContent = error.code === 'analysis_provenance_mismatch'
    ? 'The active analysis no longer matches this investigation. Reopen with the matching analysis.'
    : error.message;
}

function showTimelineTool(value) {
  const selector = $('#investigationTimelineTool');
  selector.value = value;
  selector.closest('[data-investigation-tab-panel="timeline"]')
    .querySelectorAll('[data-timeline-tool]').forEach((panel) => {
      panel.hidden = panel.dataset.timelineTool !== value;
    });
}

function bindInvestigationWorkbench() {
  const selector = $('#investigationTimelineTool');
  selector.addEventListener('change', () => showTimelineTool(selector.value));
  $('#returnToCaseRelationshipsButton').addEventListener('click', () => {
    showTimelineTool('relationships');
    $('#caseRelationshipsContent select')?.focus();
  });
  const actions = [
    ['#openTimelineWorkbenchButton', openQueryTimeline],
    ['#browseWorkbenchEntitiesButton', browseQueryEntities],
    ['#refreshWorkbenchButton', refreshQueryWorkbench],
  ];
  actions.forEach(([selector, handler]) => {
    const button = $(selector);
    if (button) button.addEventListener('click', () => handler().catch(showQueryError));
  });
  renderQueryFilters();
}

function renderQueryFilters() {
  const target = $('#workbenchFilters');
  if (!target) return;
  target.replaceChildren();
  const controls = queryNode('div', 'workbench-filter-grid');
  queryFilterFields.forEach(([field, label]) => {
    const wrapper = queryNode('label', 'workbench-filter');
    wrapper.append(queryNode('span', '', label));
    const options = queryControlledFilters[field];
    const input = queryNode(options ? 'select' : 'input');
    if (options) {
      const empty = queryNode('option', '', 'Any');
      empty.value = '';
      input.append(empty);
      options.forEach((value) => {
        const option = queryNode('option', '', value.replaceAll('_', ' '));
        option.value = value;
        input.append(option);
      });
    } else {
      input.type = 'text';
    }
    input.dataset.queryFilter = field;
    input.value = queryWorkbench.filters[field] || '';
    wrapper.append(input);
    controls.append(wrapper);
  });
  const actions = queryNode('div', 'workspace-actions');
  const apply = queryNode('button', 'primary-button', 'Apply Filters');
  apply.type = 'button';
  apply.addEventListener('click', () => {
    queryWorkbench.filters = {};
    target.querySelectorAll('[data-query-filter]').forEach((input) => {
      if (input.value.trim()) queryWorkbench.filters[input.dataset.queryFilter] = input.value.trim();
    });
    target.closest('details').open = false;
    target.closest('details').querySelector('summary').focus();
    openQueryTimeline().catch(showQueryError);
  });
  const clear = queryNode('button', '', 'Clear Filters');
  clear.type = 'button';
  clear.addEventListener('click', () => {
    queryWorkbench.filters = {};
    renderQueryFilters();
    $('#workbenchFilters button:last-child')?.focus();
    openQueryTimeline().catch(showQueryError);
  });
  actions.append(apply, clear);
  target.append(controls, actions);
  renderActiveQueryFilters();
}

function renderActiveQueryFilters() {
  const target = $('#workbenchActiveFilters');
  if (!target) return;
  target.replaceChildren(queryNode('strong', '', 'Active Filters'));
  const values = Object.entries(queryWorkbench.filters);
  if (!values.length) target.append(queryNode('span', 'muted', 'None'));
  values.forEach(([field, value]) => {
    const label = queryFilterFields.find(([key]) => key === field)?.[1] || field;
    target.append(queryNode('span', 'pill', `${label}: ${value}`));
  });
}

async function openQueryTimeline() {
  const target = $('#workbenchContent');
  if (!target) return;
  renderActiveQueryFilters();
  const query = new URLSearchParams(queryWorkbench.filters).toString();
  await loadWebPanel(target, target, $('#timelineRequestStatus'), 'Loading timeline…',
    () => queryGet(`${queryBase()}/timeline${query ? `?${query}` : ''}`),
    (payload) => renderQueryTimeline(payload, target));
}

function renderQueryTimeline(payload, target) {
  const timed = asArray(payload.timed_entries);
  const entries = timed.concat(asArray(payload.untimed_entries));
  if (!entries.length) {
    target.replaceChildren(queryNode('p', 'muted', 'No timeline entries match the current filters.'));
    return;
  }

  renderWorkbenchPages(target, entries.length, (rows, start, end, restore) => {
    for (let index = start; index < end; index += 1) {
      const untimed = index >= timed.length;
      if (index === start || index === timed.length) {
        rows.append(queryNode('h4', '', untimed ? 'Untimed Investigation Context' : 'Chronological Activity'));
      }
      const row = queryTimelineRow(entries[index], untimed, '#workbenchContent', () => restore(row));
      rows.append(row);
    }
  });
}

function renderWorkbenchPages(target, length, renderRows, { initialPage = 0, onPageChange } = {}) {
  const rows = queryNode('div', 'workbench-page-rows');
  const controls = queryNode('div', 'workspace-actions workbench-pagination');
  const previous = queryNode('button', '', 'Previous page');
  const next = queryNode('button', '', 'Next page');
  previous.type = next.type = 'button';
  const count = queryNode('span', 'muted');
  count.setAttribute('role', 'status');
  count.tabIndex = -1;
  const pageCount = Math.ceil(length / workbenchPageSize);
  let page = Math.max(0, Math.min(initialPage, pageCount - 1));
  let pageSelect;
  if (pageCount > 1) controls.append(previous);
  controls.append(count);
  if (pageCount > 2) {
    const label = queryNode('label', 'workbench-page-label', 'Page');
    pageSelect = queryNode('select');
    for (let index = 0; index < pageCount; index += 1) {
      const option = queryNode('option', '', `${index + 1} of ${pageCount}`);
      option.value = String(index);
      pageSelect.append(option);
    }
    pageSelect.addEventListener('change', () => {
      page = Number(pageSelect.value);
      renderPage();
    });
    label.append(pageSelect);
    controls.append(label);
  }
  if (pageCount > 1) controls.append(next);

  function restore(trigger) {
    target.replaceChildren(controls, rows);
    trigger.focus();
  }

  function renderPage() {
    const start = page * workbenchPageSize;
    const end = Math.min(start + workbenchPageSize, length);
    rows.replaceChildren();
    if (length) renderRows(rows, start, end, restore);
    count.textContent = length ? `Showing ${start + 1}–${end} of ${length}` : 'No results';
    previous.disabled = page === 0;
    next.disabled = page >= pageCount - 1;
    if (pageSelect) pageSelect.value = String(page);
    onPageChange?.(page);
  }

  previous.addEventListener('click', () => {
    if (page === 0) return;
    page -= 1;
    renderPage();
    if (previous.disabled) count.focus();
  });
  next.addEventListener('click', () => {
    if (page >= pageCount - 1) return;
    page += 1;
    renderPage();
    if (next.disabled) count.focus();
  });
  target.replaceChildren(controls, rows);
  renderPage();
}

function queryTimelineRow(entry, untimed = false, targetSelector = '#workbenchContent', onBack = null) {
  const row = queryNode('button', 'workbench-row');
  row.type = 'button';
  row.append(queryNode('strong', '', `${untimed ? 'Untimed' : entry.timestamp} | ${entry.entry_type} | ${entry.title}`));
  row.addEventListener('click', () => openQueryEntry(entry.entry_id, targetSelector, onBack).catch(showQueryError));
  if (asArray(entry.sensitive_fields).length) row.append(queryNode('span', 'evidence-warning', 'Sensitive fields present'));
  if (onBack) return row;
  const sourceFiles = asArray(entry.source_files).length ? asArray(entry.source_files) : (entry.source_file ? [entry.source_file] : []);
  const sourceFormats = asArray(entry.source_formats).length ? asArray(entry.source_formats) : (entry.source_format ? [entry.source_format] : []);
  row.append(queryNode('span', 'muted', [entry.context_kind, entry.host, entry.user, entry.rule_id, ...asArray(entry.case_ids)].filter(Boolean).join(' | ')));
  if (sourceFiles.length) row.append(queryNode('span', 'muted', `Source${sourceFiles.length === 1 ? '' : 's'}: ${sourceFiles.join(', ')}${sourceFormats.length ? ` · ${sourceFormats.join(', ')}` : ''}`));
  if (entry.evidence_classification) row.append(queryNode('span', 'pill', `Analyst evidence: ${entry.evidence_classification}`));
  if (asArray(entry.hypothesis_overlays).length) row.append(queryNode('span', 'pill', 'Hypothesis overlay'));
  return row;
}

async function openQueryEntry(entryId, targetSelector, onBack = null) {
  const target = $(targetSelector);
  if (!target) return;
  const status = $(targetSelector === '#workbenchPivotContent' ? '#pivotRequestStatus' : '#timelineRequestStatus');
  await loadWebPanel(target, target, status, 'Loading timeline entry…',
    () => queryGet(`${queryBase()}/timeline/${encodeURIComponent(entryId)}`),
    (payload) => renderQueryEntry(target, targetSelector, payload, onBack));
}

function renderQueryEntry(target, targetSelector, payload, onBack) {
  target.replaceChildren(queryNode('h4', '', 'Timeline Entry Details'));
  if (onBack) {
    const back = queryNode('button', '',
      targetSelector === '#workbenchPivotContent' ? 'Back to pivot results' : 'Back to timeline');
    back.type = 'button';
    back.addEventListener('click', onBack);
    target.prepend(back);
    back.focus();
  }
  const entry = payload.entry;
  const sourceFiles = asArray(entry.source_files).length ? asArray(entry.source_files) : (entry.source_file ? [entry.source_file] : []);
  const sourceFormats = asArray(entry.source_formats).length ? asArray(entry.source_formats) : (entry.source_format ? [entry.source_format] : []);
  [
    ['Entry ID', entry.entry_id], ['Timestamp', entry.timestamp || 'Untimed'],
    ['Type', entry.entry_type], ['Source ID', entry.source_id],
    ['Source file(s)', sourceFiles.join(', ')], ['Source format(s)', sourceFormats.join(', ')],
    ['Source analysis ID', entry.source_analysis_id],
    ['Cases', asArray(entry.case_ids).join(', ') || 'None'],
    ['Title', entry.title], ['Summary', entry.summary], ['Host', entry.host],
    ['User', entry.user], ['IP', entry.ip], ['Process', entry.process],
    ['Rule', entry.rule_id], ['Severity', entry.severity],
    ['ATT&CK tactic', entry.attack_tactic],
    ['ATT&CK technique', entry.attack_technique],
    ['Why this entry is present', entry.relationship_reason],
  ].forEach(([label, value]) => {
    const line = queryNode('div', 'workbench-detail-row');
    line.append(queryNode('span', 'muted', label), queryNode('strong', '', value || 'None'));
    target.append(line);
  });
  const actions = queryNode('div', 'workspace-actions');
  if (payload.navigation.evidence_id) {
    const button = queryNode('button', '', 'View Evidence');
    button.addEventListener('click', () => {
      inspectQueryEvidence(payload.navigation.evidence_id, targetSelector, button).catch(showQueryError);
    });
    actions.append(button);
  }
  asArray(payload.navigation.hypothesis_ids).forEach((id) => {
    const button = queryNode('button', '', `View Hypothesis ${id}`);
    button.addEventListener('click', () => {
      openInvestigationDrilldown(button, 'summary', '#reasoningWorkspace', (back) =>
        showWebHypothesis(id, back, 'Back to timeline entry')).catch(showQueryError);
    });
    actions.append(button);
  });
  asArray(payload.navigation.decision_ids).forEach((id) => {
    const button = queryNode('button', '', `View Decision ${id}`);
    button.addEventListener('click', () => {
      openInvestigationDrilldown(button, 'summary', '#reasoningWorkspace', (back) =>
        showQueryDecision(id, back, 'Back to timeline entry')).catch(showQueryError);
    });
    actions.append(button);
  });
  target.append(actions);
}

async function showQueryDecision(id, onBack = null, backLabel = 'Back to decisions') {
  const target = $('#reasoningWorkspace');
  const payload = await reasoningGet(`${activeReasoningBase()}/reasoning/decisions/${encodeURIComponent(id)}`);
  if (!target?.isConnected) return;
  openReasoningDetail(target, onBack, backLabel);
  target.append(renderWebDecision(payload.decision));
}

async function browseQueryEntities(type = '') {
  const target = $('#workbenchPivotContent');
  if (!target) return;
  const path = `${queryBase()}/entities${type ? `?type=${encodeURIComponent(type)}` : ''}`;
  await loadWebPanel(target, target, $('#pivotRequestStatus'), 'Loading entities…',
    () => queryGet(path), (payload) => renderQueryEntities(target, payload, type));
}

function renderQueryEntities(target, payload, type) {
  $('#returnToCaseRelationshipsButton').hidden = true;
  target.replaceChildren(queryNode('h4', '', 'Normalized Entities'));
  const select = queryNode('select');
  ['', 'host', 'user', 'ip', 'process', 'service', 'rule', 'attack_technique', 'case', 'evidence', 'hypothesis'].forEach((value) => {
    const option = queryNode('option', '', value || 'All entity types');
    option.value = value;
    select.append(option);
  });
  select.value = type;
  select.setAttribute('aria-label', 'Entity type');
  select.addEventListener('change', () => browseQueryEntities(select.value).catch(showQueryError));
  const label = queryNode('label', 'workspace-list-search', 'Search entities');
  const search = queryNode('input');
  search.type = 'search';
  search.placeholder = 'Entity value or type';
  label.append(search);
  const results = queryNode('div');
  target.append(select, label, results);
  const entities = asArray(payload.entities);

  function renderMatches() {
    const matching = entities.filter((entity) => matchesWorkspaceSearch(
      search.value, entity.entity_type, entity.display_value, entity.normalized_value,
    ));
    if (!matching.length) {
      results.replaceChildren(queryNode('p', 'muted', entities.length
        ? 'No entities match this search.' : 'No entities are available for this type.'));
      return;
    }
    renderWorkbenchPages(results, matching.length, (rows, start, end) => {
      for (const entity of matching.slice(start, end)) {
        const row = queryNode('div', 'workbench-row');
        row.append(
          queryNode('strong', '', `${entity.entity_type}: ${entity.display_value}`),
          queryNode('span', 'muted', `Normalized: ${entity.normalized_value}`),
          queryNode('span', '', `Events ${entity.observed_counts.events} | Alerts ${entity.observed_counts.alerts} | Cases ${entity.observed_counts.cases}`),
          queryNode('span', 'muted', `First ${entity.first_seen || 'Untimed'} | Last ${entity.last_seen || 'Untimed'}`),
        );
        const button = queryNode('button', '', 'Open Pivot');
        button.type = 'button';
        button.addEventListener('click', () => {
          const previous = [...target.childNodes];
          openQueryPivot(entity, false, () => {
            target.replaceChildren(...previous);
            button.focus();
          }).catch(showQueryError);
        });
        row.append(button);
        rows.append(row);
      }
    });
  }
  search.addEventListener('input', renderMatches);
  renderMatches();
}

async function openQueryPivot(entity, fromRelationships = false, onBack = null) {
  const target = $('#workbenchPivotContent');
  if (!target) return;
  const root = `${queryBase()}/entities/${encodeURIComponent(entity.entity_id)}`;
  const categories = [
    ['events', 'Events'], ['alerts', 'Alerts'], ['cases', 'Cases'],
    ['evidence', 'Evidence'], ['hypotheses', 'Hypotheses'],
    ['related', 'Related Entities'], ['timeline', 'Timeline'],
  ];
  const status = $(fromRelationships ? '#caseRelationshipPivotStatus' : '#pivotRequestStatus');
  await loadWebPanel(target, target, status, 'Loading entity pivot…',
    () => Promise.all(categories.map(([name]) => queryGet(`${root}/${name}`))),
    (payloads) => renderQueryPivot(target, entity, categories, payloads, fromRelationships, onBack));
}

function renderQueryPivot(target, entity, categories, payloads, fromRelationships, onBack) {
  const back = $('#returnToCaseRelationshipsButton');
  back.hidden = !fromRelationships;
  if (fromRelationships) {
    showTimelineTool('pivot');
    back.focus();
  }
  const heading = queryNode('h4', '', `${entity.entity_type}: ${entity.display_value}`);
  const select = queryNode('select');
  const label = queryNode('label', 'workbench-filter', 'Result category');
  label.append(select);
  const results = queryNode('div');
  const groups = categories.map(([name, title], index) => {
    const payload = payloads[index];
    const timed = name === 'timeline' ? asArray(payload.timed_entries) : [];
    const items = name === 'timeline'
      ? timed.concat(asArray(payload.untimed_entries))
      : asArray(name === 'related' ? payload.relationships : payload.matches);
    select.append(queryNode('option', '', `${title} (${items.length})`));
    return { name, items, timedCount: timed.length };
  });

  function renderCategory() {
    const { name, items, timedCount } = groups[select.selectedIndex];
    if (!items.length) {
      results.replaceChildren(queryNode('p', 'muted', 'No results in this category.'));
      return;
    }
    renderWorkbenchPages(results, items.length, (rows, start, end) => {
      for (let index = start; index < end; index += 1) {
        const item = items[index];
        if (name === 'timeline') {
          const row = queryTimelineRow(item, index >= timedCount, '#workbenchPivotContent', () => {
            target.replaceChildren(heading, label, results);
            row.focus();
          });
          rows.append(row);
        } else {
          rows.append(renderPivotMatch(item, name));
        }
      }
    });
  }

  const firstNonempty = groups.findIndex((group) => group.items.length);
  select.selectedIndex = Math.max(0, firstNonempty);
  select.addEventListener('change', renderCategory);
  target.replaceChildren(heading, label, results);
  renderCategory();
  if (onBack) {
    const returnButton = queryNode('button', '', 'Back to entities');
    returnButton.type = 'button';
    returnButton.addEventListener('click', onBack);
    target.prepend(returnButton);
    returnButton.focus();
  } else if (!fromRelationships) {
    select.focus();
  }
}

function renderPivotMatch(item, category) {
  const row = queryNode('div', 'workbench-pivot-row');
  const identity = category === 'related'
    ? `${item.entity.entity_type}: ${item.entity.display_value}`
    : `${item.source_type}: ${item.source_id}`;
  row.append(queryNode('strong', '', identity), queryNode('span', '', `Reason: ${item.relationship_reason}`));
  if (item.evidence_classification) row.append(queryNode('span', 'pill', `Analyst evidence: ${item.evidence_classification}`));
  if (item.evidence_id) {
    const evidence = queryNode('button', '', 'View Evidence');
    evidence.addEventListener('click', () => {
      inspectQueryEvidence(item.evidence_id, '#workbenchPivotContent', evidence).catch(showQueryError);
    });
    row.append(evidence);
  }
  asArray(item.hypothesis_overlays).forEach((overlay) => {
    const hypothesis = queryNode('button', '', `Hypothesis ${overlay.hypothesis_id}: ${overlay.relationship} (${overlay.state})`);
    hypothesis.addEventListener('click', () => {
      openInvestigationDrilldown(hypothesis, 'summary', '#reasoningWorkspace', (back) =>
        showWebHypothesis(overlay.hypothesis_id, back, 'Back to pivot results')).catch(showQueryError);
    });
    row.append(hypothesis);
  });
  asArray(item.decision_overlays).forEach((overlay) => {
    const decision = queryNode('button', '', `Decision ${overlay.decision_id}: ${overlay.decision_type}`);
    decision.addEventListener('click', () => {
      openInvestigationDrilldown(decision, 'summary', '#reasoningWorkspace', (back) =>
        showQueryDecision(overlay.decision_id, back, 'Back to pivot results')).catch(showQueryError);
    });
    row.append(decision);
  });
  return row;
}

async function inspectQueryEvidence(evidenceId, targetSelector, trigger) {
  const target = $(targetSelector);
  if (!target) return;
  const previousContent = Array.from(target.childNodes);
  const backLabel = trigger.closest('.workbench-pivot-row') ? 'Back to pivot results' : 'Back to timeline entry';
  await inspectEvidence(evidenceId, false, targetSelector, () => {
    target.replaceChildren(...previousContent);
    trigger.focus();
  }, backLabel);
}

async function refreshQueryWorkbench() {
  const id = state.activeInvestigation.investigation.investigation_id;
  if (await openInvestigation(id)) await openQueryTimeline();
}

function bindInvestigationReplay(sourceAvailable) {
  const open = $('#openInvestigationReplayButton');
  const previous = $('#previousReplayEventButton');
  const next = $('#nextReplayEventButton');
  const result = $('#investigationReplayEvent');
  let replay;
  let index = 0;

  if (!sourceAvailable) {
    result.textContent = 'Load the matching source analysis to replay this case.';
  }

  function renderEvent() {
    const event = replay.events[index];
    result.replaceChildren(
      queryNode('p', 'mono', replay.case_id + ' · Event ' + (index + 1) + ' of ' + replay.events.length),
      queryNode('p', 'muted', event.timestamp + ' · ' + event.type),
      queryNode('p', '', event.description),
    );
    previous.disabled = index === 0;
    next.disabled = index === replay.events.length - 1;
  }

  previous.addEventListener('click', () => {
    if (index > 0) {
      index -= 1;
      renderEvent();
    }
  });
  next.addEventListener('click', () => {
    if (replay && index + 1 < replay.events.length) {
      index += 1;
      renderEvent();
    }
  });
  open.addEventListener('click', async () => {
    open.disabled = previous.disabled = next.disabled = true;
    replay = undefined;
    index = 0;
    result.textContent = 'Loading replay…';
    try {
      const payload = await investigationRequest('GET', queryBase() + '/replay');
      if (!result.isConnected) return;
      if (payload.revision !== state.activeInvestigation?.revision) {
        result.textContent = 'Investigation changed. Reopen it to load its current replay.';
      } else if (!payload.case_id) {
        result.textContent = 'No scoped case is available for replay.';
      } else if (!payload.events.length) {
        result.textContent = 'No timeline events are available for ' + payload.case_id + '.';
      } else {
        replay = payload;
        renderEvent();
      }
    } catch (error) {
      if (result.isConnected) result.textContent = error.message;
    } finally {
      open.disabled = false;
    }
  });
}

function bindCaseRelationships(sourceAvailable) {
  const open = $('#openCaseRelationshipsButton');
  const status = $('#caseRelationshipsStatus');
  const content = $('#caseRelationshipsContent');
  if (!sourceAvailable) {
    status.textContent = 'Load the matching source analysis to review case relationships.';
  }

  open.addEventListener('click', async () => {
    open.disabled = true;
    status.textContent = 'Loading case relationships…';
    content.replaceChildren();
    try {
      const payload = await investigationRequest('GET', queryBase() + '/case-relationships');
      if (!content.isConnected) return;
      if (payload.revision !== state.activeInvestigation?.revision) {
        status.textContent = 'Investigation changed. Reopen it to load its current relationships.';
      } else if (!payload.case_id) {
        status.textContent = 'No scoped case is available for relationship review.';
      } else if (!payload.relationships.length) {
        status.textContent = 'No relationships were inferred for ' + payload.case_id + '.';
      } else {
        status.textContent = payload.case_id + ' · ' + payload.relationships.length
          + ' case-derived relationship(s). These links do not prove direct interaction.';
        renderCaseRelationships(content, status, payload.relationships);
      }
    } catch (error) {
      if (content.isConnected) status.textContent = error.message;
    } finally {
      open.disabled = false;
    }
  });
}

function renderCaseRelationships(content, status, relationships) {
  const select = queryNode('select');
  const label = queryNode('label', 'workbench-filter', 'Relationship');
  label.append(select);
  const detail = queryNode('div', 'workbench-row');
  relationships.forEach((edge, index) => {
    select.append(queryNode('option', '', (index + 1) + '. ' + edge.source + ' — '
      + edge.relationship.replace(/_/g, ' ') + ' → ' + edge.target));
  });

  function renderSelection() {
    const edge = relationships[select.selectedIndex];
    detail.replaceChildren(
      queryNode('strong', '', edge.source + ' → ' + edge.target),
      queryNode('span', '', 'Relationship: ' + edge.relationship.replace(/_/g, ' ')),
      queryNode('span', 'muted', 'Case evidence: ' + (edge.evidence || 'Unavailable')),
    );
    for (const side of ['source', 'target']) {
      const entityId = edge[side + '_entity_id'];
      if (!entityId) continue;
      const button = queryNode('button', '', 'Open ' + side + ' pivot: ' + edge[side]);
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const entity = await investigationRequest('GET', queryBase() + '/entities/'
            + encodeURIComponent(entityId));
          if (!button.isConnected) return;
          await openQueryPivot(entity.entity, true);
        } catch (error) {
          if (button.isConnected) status.textContent = error.message;
        } finally {
          button.disabled = false;
        }
      });
      detail.append(button);
    }
  }

  select.addEventListener('change', renderSelection);
  content.replaceChildren(label, detail);
  renderSelection();
}
