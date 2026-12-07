function analysisNode(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function appendAnalysisPages(target, items, renderItem) {
  if (!items.length) return;
  const pages = analysisNode('div', undefined, 'analysis-paged-results');
  target.append(pages);
  renderWorkbenchPages(pages, items.length, (rows, start, end) => {
    for (const item of items.slice(start, end)) rows.append(renderItem(item));
  });
}

function analysisLabel(value) {
  return String(value || 'unknown').replaceAll('_', ' ');
}

function analysisEmpty(title, detail) {
  const empty = analysisNode('div', undefined, 'empty-state');
  empty.append(analysisNode('strong', title), analysisNode('p', detail));
  return empty;
}

function analysisPill(value, className) {
  return analysisNode('span', analysisLabel(value), 'pill ' + (className || ''));
}

function analysisMetric(label, value, unavailable) {
  const metric = analysisNode('div', undefined, 'analysis-metric');
  metric.append(
    analysisNode('span', label, 'metric-label'),
    analysisNode('strong', unavailable ? 'Unavailable' : value, 'metric-value'),
  );
  return metric;
}

async function loadSecurityAnalysis() {
  const [response, entitiesResponse] = await Promise.all([
    fetch('/api/security-analysis', { cache: 'no-store' }),
    fetch('/api/security-analysis/entities', { cache: 'no-store' }),
  ]);
  const [payload, entityDiscovery] = await Promise.all([
    response.json(), entitiesResponse.json(),
  ]);
  if (!response.ok) throw new Error(payload.error || 'Unable to load Security Analysis');
  if (!entitiesResponse.ok) throw new Error(entityDiscovery.error || 'Unable to load observed entities');
  state.securityAnalysis = payload;
  state.analysisEntityDiscovery = entityDiscovery;
  renderSecurityAnalysis();
}

function setAnalysisTab(tab) {
  state.analysisTab = tab;
  document.querySelectorAll('[data-analysis-tab]').forEach((button) => {
    const active = button.dataset.analysisTab === tab;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
    button.setAttribute('aria-controls', 'analysis-panel-' + button.dataset.analysisTab);
    button.tabIndex = active ? 0 : -1;
  });
  document.querySelectorAll('[data-analysis-panel]').forEach((panel) => {
    panel.id = 'analysis-panel-' + panel.dataset.analysisPanel;
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', 'analysis-tab-' + panel.dataset.analysisPanel);
    panel.hidden = panel.dataset.analysisPanel !== tab;
  });
}

function renderAnalysisMode() {
  const mode = state.securityAnalysis?.overview?.mode || 'offline';
  const target = document.querySelector('#analysisMode');
  if (!target) return;
  target.className = 'status-indicator ' + (mode === 'full' ? 'status-available' : 'status-neutral');
  target.replaceChildren(analysisNode('span'));
  target.append(document.createTextNode(mode === 'full' ? 'FULL · machine + analyst' : 'OFFLINE · durable analyst state'));
}

function renderAnalysisOverview() {
  const target = document.querySelector('#analysisOverview');
  const overview = state.securityAnalysis?.overview;
  if (!target || !overview) return;
  target.replaceChildren();
  const context = analysisNode('div', undefined, 'analysis-context-strip');
  context.append(
    analysisNode('strong', overview.mode === 'full' ? 'Current machine context available' : 'Machine context unavailable'),
    analysisNode('span', overview.mode === 'full'
      ? 'FULL combines current machine analysis with durable analyst state.'
      : 'OFFLINE is a valid durable-state view; machine counts are intentionally unavailable.'),
  );
  const metrics = analysisNode('div', undefined, 'analysis-metrics');
  metrics.append(
    analysisMetric('Investigations', overview.investigation_count),
    analysisMetric('Active findings', overview.active_finding_count),
    analysisMetric('Open actions', overview.open_response_action_count),
    analysisMetric('Machine alerts', overview.alert_count, overview.alert_count === null),
    analysisMetric('Pipeline Hunts', overview.hunt_count, overview.hunt_count === null),
  );
  const grid = analysisNode('div', undefined, 'analysis-overview-grid');
  const attack = analysisNode('section', undefined, 'panel analysis-summary-panel');
  attack.append(analysisNode('h3', 'Observed ATT&CK activity'));
  const attackFacts = analysisNode('div', undefined, 'analysis-fact-list');
  const summary = state.securityAnalysis.attack;
  [
    ['Observations', summary.observation_count], ['Tactics', summary.tactic_count],
    ['Techniques', summary.technique_count], ['Analyst', summary.analyst_observation_count],
    ['Machine', summary.mode === 'full' ? summary.machine_observation_count : 'Unavailable'],
  ].forEach(([label, value]) => attackFacts.append(analysisNode('span', label + ' ' + value)));
  attack.append(attackFacts, analysisNode('p', 'Observed or recorded mappings only. Detection owns rule coverage.'));
  const recent = analysisNode('section', undefined, 'panel analysis-summary-panel');
  recent.append(analysisNode('h3', 'Recent recorded activity'));
  if (!overview.recent_activity.length) recent.append(analysisEmpty('No recent activity', 'No timed analyst or machine observations are available.'));
  overview.recent_activity.slice(0, 6).forEach((row) => {
    const item = analysisNode('div', undefined, 'analysis-compact-row');
    item.append(analysisPill(row.origin, 'attribution-' + row.origin), analysisNode('span', row.timestamp, 'mono'), analysisNode('strong', row.description));
    recent.append(item);
  });
  grid.append(attack, recent);
  target.append(context, metrics, grid);
}

function investigationButton(investigationId) {
  const button = analysisNode('button', investigationId, 'link-button mono');
  button.type = 'button';
  button.addEventListener('click', () => {
    openInvestigationFromView(investigationId, button).catch(showAnalysisError);
  });
  return button;
}

function attackPivot(value) {
  const button = analysisNode('button', value, 'link-button mono');
  button.type = 'button';
  button.addEventListener('click', () => {
    state.analysisTechniqueQuery = String(value).match(/T[0-9]{4}(?:\.[0-9]{3})?/i)?.[0] || value;
    setAnalysisTab('hunts');
    renderAnalysisHunts();
    document.querySelector('#analysisHunts .analysis-projection h3')?.focus();
  });
  return button;
}

const entitySearchRequests = {};

async function searchAnalysisEntity(entityType, value) {
  const params = new URLSearchParams({ type: entityType, value });
  const target = document.querySelector('#analysisEntityResult');
  const status = document.querySelector('#analysisEntityRequestStatus');
  const origin = document.activeElement;
  await loadWebPanel(entitySearchRequests, target, status, 'Searching for matching observations…', async () => {
    const response = await fetch('/api/security-analysis/entity?' + params, { cache: 'no-store' });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Unable to explore entity');
    return payload;
  }, (payload) => {
    state.analysisEntityResult = payload;
    renderAnalysisEntity();
    if (state.view === 'analysis' && state.analysisTab === 'entities' && document.activeElement === origin) {
      target?.querySelector('h3')?.focus();
    }
  });
}

function selectDiscoveredEntity(entity) {
  const type = document.querySelector('#analysisEntityType');
  const value = document.querySelector('#analysisEntityValue');
  if (type) type.value = entity.entity_type;
  if (value) value.value = entity.display_value;
  searchAnalysisEntity(entity.entity_type, entity.display_value).catch(showAnalysisError);
}

function renderAnalysisEntityDiscovery() {
  const target = document.querySelector('#analysisEntityDiscovery');
  const discovery = state.analysisEntityDiscovery;
  if (!target) return;
  target.replaceChildren();
  if (!discovery) return;
  const section = analysisNode('section', undefined, 'analysis-entity-discovery');
  const head = analysisNode('div', undefined, 'analysis-entity-discovery-head');
  head.append(
    analysisNode('div', undefined),
    analysisNode('span', discovery.mode === 'full'
      ? 'Current machine + analyst observations'
      : 'OFFLINE · machine context unavailable', 'muted'),
  );
  head.firstChild.append(
    analysisNode('div', 'Exact normalized values', 'eyebrow'),
    analysisNode('h3', 'Observed entities'),
  );
  section.append(head);
  if (!discovery.entities.length) {
    section.append(analysisEmpty(
      'No authoritative entity values are discoverable',
      discovery.machine_context_available
        ? 'Current machine and analyst projections contain no structured entity values.'
        : 'Machine context is unavailable. Persisted Investigation state does not contain standalone entity values that can be safely reconstructed offline.',
    ));
    target.append(section);
    return;
  }
  const groups = analysisNode('div', undefined, 'analysis-entity-groups');
  const labels = { host: 'Hosts', user: 'Users', ip: 'IP addresses', process: 'Processes' };
  ['host', 'user', 'ip', 'process'].forEach((entityType) => {
    const entities = discovery.entities.filter((entity) => entity.entity_type === entityType);
    if (!entities.length) return;
    const group = analysisNode('details', undefined, 'analysis-entity-group');
    group.append(analysisNode('summary', `${labels[entityType]} (${entities.length})`));
    appendAnalysisPages(group, entities, (entity) => {
      const button = analysisNode('button', undefined, 'analysis-entity-option');
      button.type = 'button';
      button.append(
        analysisNode('strong', entity.display_value, 'mono'),
        analysisNode('span', entity.observation_count + ' observations', 'muted'),
        analysisNode('span', 'Machine ' + entity.machine_observation_count + ' · Analyst ' + entity.analyst_observation_count, 'analysis-entity-attribution'),
      );
      button.addEventListener('click', () => selectDiscoveredEntity(entity));
      return button;
    });
    groups.append(group);
  });
  section.append(groups);
  target.append(section);
}

function renderAnalysisEntity() {
  const target = document.querySelector('#analysisEntityResult');
  const result = state.analysisEntityResult;
  if (!target) return;
  target.replaceChildren();
  if (!result) return;
  const context = analysisNode('div', undefined, 'analysis-context-strip');
  const heading = analysisNode('h3', result.query);
  heading.tabIndex = -1;
  context.append(heading, analysisNode('span', result.mode.toUpperCase() + ' · exact normalized match · ' + result.observation_count + ' observations'));
  const grid = analysisNode('div', undefined, 'analysis-browser');
  const list = analysisNode('div', undefined, 'analysis-list');
  if (!result.observations.length) list.append(analysisEmpty('No exact observations', result.mode === 'offline' ? 'Machine context is unavailable and durable state has no exact match.' : 'No structured observation exactly matches this entity.'));
  appendAnalysisPages(list, result.observations, (row) => {
    const item = analysisNode('article', undefined, 'analysis-list-row');
    item.append(analysisPill(row.origin, 'attribution-' + row.origin), analysisNode('strong', row.title), analysisNode('span', analysisLabel(row.source_type) + ' · ' + row.source_id, 'mono muted'));
    if (row.investigation_id) item.append(investigationButton(row.investigation_id));
    return item;
  });
  const detail = analysisNode('details', undefined, 'analysis-detail summary-disclosure');
  const relatedCount = result.related_entities.length + result.attack_techniques.length;
  detail.append(analysisNode('summary', `Related structured context (${relatedCount})`));
  const related = analysisNode('div', undefined, 'analysis-fact-list');
  appendAnalysisPages(related, result.related_entities, (row) =>
    analysisNode('div', analysisLabel(row.entity_type) + ': ' + row.entity_value + ' · ' + row.observation_count));
  if (result.related_entities.length) detail.append(analysisNode('h4', 'Related entities'), related);
  const techniques = analysisNode('div', undefined, 'analysis-pivots');
  appendAnalysisPages(techniques, result.attack_techniques, (row) => attackPivot(row.value));
  if (result.attack_techniques.length) detail.append(analysisNode('h4', 'Explicit ATT&CK mappings'), techniques);
  grid.append(list);
  if (relatedCount) grid.append(detail);
  target.append(context, grid);
}

function renderAnalysisAttack() {
  const target = document.querySelector('#analysisAttack');
  const summary = state.securityAnalysis?.attack;
  if (!target || !summary) return;
  target.replaceChildren();
  const notice = analysisNode('div', undefined, 'analysis-semantic-notice');
  notice.append(analysisNode('strong', 'Observed activity, not Detection Coverage'), analysisNode('span', 'Only explicit machine or analyst ATT&CK mappings appear here.'));
  const browser = analysisNode('div', undefined, 'analysis-browser');
  const tactics = analysisNode('section', undefined, 'analysis-list');
  tactics.append(analysisNode('h3', 'By tactic'));
  appendAnalysisPages(tactics, summary.tactics, (row) => {
    const item = analysisNode('div', undefined, 'analysis-list-row');
    item.append(analysisNode('strong', row.tactic), analysisNode('span', row.observation_count + ' observations · machine ' + row.machine_observation_count + ' · analyst ' + row.analyst_observation_count, 'muted'));
    return item;
  });
  const techniques = analysisNode('section', undefined, 'analysis-list');
  techniques.append(analysisNode('h3', 'By technique'));
  appendAnalysisPages(techniques, summary.techniques, (row) => {
    const item = analysisNode('div', undefined, 'analysis-list-row');
    item.append(attackPivot(row.technique_key), analysisNode('span', row.observation_count + ' observations · ' + row.investigation_count + ' investigations', 'muted'));
    return item;
  });
  if (!summary.observation_count) tactics.append(analysisEmpty('No recorded mappings', 'No explicit ATT&CK observations are available.'));
  browser.append(tactics, techniques);
  target.append(notice, browser);
}

function renderRelationshipDetail(row, target) {
  target.replaceChildren();
  const heading = analysisNode('h3', row.display_value);
  heading.tabIndex = -1;
  target.append(analysisPill(row.relationship_type), heading, analysisNode('p', row.explanation));
  const facts = analysisNode('div', undefined, 'analysis-fact-list');
  facts.append(analysisNode('span', row.observation_count + ' supporting observations'), analysisNode('span', row.machine_observation_count + ' machine'), analysisNode('span', row.analyst_observation_count + ' analyst'));
  target.append(facts, analysisNode('h4', 'Participating Investigations'));
  const pivots = analysisNode('div', undefined, 'analysis-pivots');
  appendAnalysisPages(pivots, row.investigation_ids, investigationButton);
  const observations = analysisNode('details', undefined, 'summary-disclosure');
  observations.append(analysisNode('summary', `Recent supporting observations (${row.recent_observations.length})`));
  appendAnalysisPages(observations, row.recent_observations, (observation) => {
    const item = analysisNode('div', undefined, 'analysis-compact-row');
    item.append(analysisPill(observation.attribution, 'attribution-' + observation.attribution), analysisNode('strong', observation.title), analysisNode('span', observation.source_id, 'mono muted'));
    return item;
  });
  if (!row.recent_observations.length) {
    observations.append(analysisNode('p', 'No recent supporting observations are available.', 'muted'));
  }
  target.append(pivots, observations);
  return heading;
}

function renderAnalysisRelationships() {
  const target = document.querySelector('#analysisRelationships');
  const summary = state.securityAnalysis?.relationships;
  if (!target || !summary) return;
  target.replaceChildren();
  const caution = analysisNode('div', undefined, 'analysis-semantic-notice caution');
  caution.append(analysisNode('strong', 'Shared observations do not establish identity or cause'), analysisNode('span', 'Overlap does not establish the same attacker, attack, campaign, or cause.'));
  const browser = analysisNode('div', undefined, 'analysis-browser');
  const list = analysisNode('div', undefined, 'analysis-list');
  const detail = analysisNode('aside', undefined, 'analysis-detail');
  if (!summary.relationships.length) {
    list.append(analysisEmpty('No cross-Investigation overlap', 'No exact shared entities or explicit ATT&CK mappings span two Investigations.'));
    detail.append(analysisEmpty('Select a relationship', 'Supporting observations and attribution appear here.'));
  }
  if (summary.relationships.length) {
    const back = analysisNode('button', 'Back to selected relationship', 'analysis-back-to-relationship');
    back.type = 'button';
    back.addEventListener('click', () => {
      list.querySelector('[aria-pressed="true"]')?.focus();
    });
    const updateDetail = (relationship) => {
      const heading = renderRelationshipDetail(relationship, detail);
      detail.append(back);
      return heading;
    };
    renderWorkbenchPages(list, summary.relationships.length, (rows, start, end) => {
      updateDetail(summary.relationships[start]);
      for (const row of summary.relationships.slice(start, end)) {
        const button = analysisNode('button', undefined, 'analysis-list-row');
        button.type = 'button';
        button.append(analysisPill(row.relationship_type), analysisNode('strong', row.display_value), analysisNode('span', row.investigation_ids.length + ' investigations · ' + row.observation_count + ' observations', 'muted'));
        button.addEventListener('click', () => {
          rows.querySelector('[aria-pressed="true"]')?.setAttribute('aria-pressed', 'false');
          button.setAttribute('aria-pressed', 'true');
          const heading = updateDetail(row);
          if (window.matchMedia('(max-width: 820px)').matches) heading.focus();
        });
        button.setAttribute('aria-pressed', String(row === summary.relationships[start]));
        rows.append(button);
      }
    });
  }
  browser.append(list, detail);
  target.append(caution, browser);
}

function renderAnalysisTimeline() {
  const target = document.querySelector('#analysisTimeline');
  const timeline = state.securityAnalysis?.timeline;
  if (!target || !timeline) return;
  target.replaceChildren();
  const notice = analysisNode('div', undefined, 'analysis-semantic-notice');
  notice.append(analysisNode('strong', 'Chronology is not causality'), analysisNode('span', 'Ordering recorded activity does not establish a shared attack, campaign, or causal relationship.'));
  const filters = analysisNode('div', undefined, 'analysis-filter-bar');
  const disclosure = analysisNode('details', undefined, 'analysis-untimed');
  const filterSummary = analysisNode('summary', 'Filters');
  disclosure.append(filterSummary, filters);
  const toolbar = analysisNode('div', undefined, 'workspace-actions analysis-timeline-toolbar');
  const activeFilters = analysisNode('div', undefined, 'pill-row');
  const results = analysisNode('div');
  const exportButton = analysisNode('button', 'Export filtered CSV', 'link-button');
  exportButton.type = 'button';
  const refreshResults = () => renderAnalysisTimelineResults(timeline, results, exportButton, activeFilters, filterSummary);
  const startInput = analysisNode('input');
  startInput.type = 'datetime-local';
  startInput.step = '60';
  startInput.dataset.analysisTimelineFilter = 'start_time';
  startInput.value = state.analysisTimelineFilters.start_time || '';
  const startLabel = analysisNode('label', 'From (local time)');
  startLabel.append(startInput);
  const endInput = analysisNode('input');
  endInput.type = 'datetime-local';
  endInput.step = '60';
  endInput.dataset.analysisTimelineFilter = 'end_time';
  endInput.value = state.analysisTimelineFilters.end_time || '';
  const endLabel = analysisNode('label', 'To (local time)');
  endLabel.append(endInput);
  const updateTimeWindow = () => {
    state.analysisTimelineFilters.start_time = startInput.value;
    state.analysisTimelineFilters.end_time = endInput.value;
    refreshResults();
  };
  startInput.addEventListener('change', updateTimeWindow);
  endInput.addEventListener('change', updateTimeWindow);
  filters.append(startLabel, endLabel);
  const searchInput = analysisNode('input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Title, source, or Investigation ID';
  searchInput.value = state.analysisTimelineFilters.query || '';
  const searchLabel = analysisNode('label', 'Search timeline');
  searchLabel.append(searchInput);
  const applySearch = () => {
    const query = searchInput.value.trim();
    if (query) state.analysisTimelineFilters.query = query;
    else delete state.analysisTimelineFilters.query;
    refreshResults();
  };
  const searchButton = analysisNode('button', 'Search', 'link-button');
  searchButton.type = 'button';
  searchButton.addEventListener('click', applySearch);
  searchInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      applySearch();
    }
  });
  toolbar.append(searchLabel, searchButton);
  const quickRanges = analysisNode('div', undefined, 'analysis-time-presets');
  quickRanges.append(analysisNode('span', 'Quick range', 'muted'));
  const localInputValue = (date) => {
    const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
    return local.toISOString().slice(0, 16);
  };
  [
    ['Last 1 hour', 60 * 60 * 1000],
    ['Last 24 hours', 24 * 60 * 60 * 1000],
    ['Last 7 days', 7 * 24 * 60 * 60 * 1000],
  ].forEach(([label, duration]) => {
    const button = analysisNode('button', label, 'link-button');
    button.type = 'button';
    button.addEventListener('click', () => {
      const end = new Date();
      state.analysisTimelineFilters.start_time = localInputValue(
        new Date(end.getTime() - duration),
      );
      state.analysisTimelineFilters.end_time = localInputValue(end);
      startInput.value = state.analysisTimelineFilters.start_time;
      endInput.value = state.analysisTimelineFilters.end_time;
      refreshResults();
    });
    quickRanges.append(button);
  });
  filters.append(quickRanges);
  const definitions = [
    ['Investigation', 'investigation_id'], ['Source type', 'source_type'],
    ['Attribution', 'attribution'],
    ['ATT&CK tactic', 'attack_tactics'], ['ATT&CK technique', 'attack_techniques'],
  ];
  definitions.forEach(([label, key]) => {
    const wrapper = analysisNode('label', label);
    const select = analysisNode('select');
    const all = analysisNode('option', 'All'); all.value = '';
    select.append(all);
    const values = new Set();
    [...timeline.entries, ...timeline.untimed_entries].forEach((row) => {
      const value = row[key];
      (Array.isArray(value) ? value : [value]).filter(Boolean).forEach((entry) => values.add(entry));
    });
    [...values].sort().forEach((value) => { const option = analysisNode('option', value); option.value = value; select.append(option); });
    select.dataset.analysisTimelineFilter = key;
    select.addEventListener('change', () => {
      state.analysisTimelineFilters[key] = select.value;
      refreshResults();
    });
    select.value = state.analysisTimelineFilters[key] || '';
    wrapper.append(select); filters.append(wrapper);
  });
  const clearFilters = analysisNode('button', 'Clear filters', 'link-button');
  clearFilters.type = 'button';
  clearFilters.addEventListener('click', () => {
    state.analysisTimelineFilters = {};
    searchInput.value = '';
    filters.querySelectorAll('[data-analysis-timeline-filter]').forEach((input) => { input.value = ''; });
    refreshResults();
  });
  const sortLabel = analysisNode('label', 'Order');
  const sortSelect = analysisNode('select');
  [['oldest', 'Oldest first'], ['newest', 'Newest first']].forEach(([value, label]) => {
    const option = analysisNode('option', label);
    option.value = value;
    sortSelect.append(option);
  });
  sortSelect.value = state.analysisTimelineSort || 'oldest';
  sortSelect.addEventListener('change', (event) => {
    state.analysisTimelineSort = event.target.value;
    refreshResults();
  });
  sortLabel.append(sortSelect);
  toolbar.append(sortLabel, clearFilters, exportButton);
  target.append(notice, toolbar, disclosure, activeFilters, results);
  refreshResults();
}


function filterAnalysisTimeline(timeline, filters, sort) {
  const startTime = filters.start_time
    ? new Date(filters.start_time).getTime() : null;
  const endTime = filters.end_time
    ? new Date(filters.end_time).getTime() : null;
  const invalidRange = (startTime !== null && !Number.isFinite(startTime))
    || (endTime !== null && !Number.isFinite(endTime))
    || (startTime !== null && endTime !== null && startTime > endTime);
  const fieldFilters = Object.entries(filters)
    .filter(([key]) => key !== 'start_time' && key !== 'end_time' && key !== 'query');
  const searchQuery = String(filters.query || '').trim().toLocaleLowerCase();
  const matches = (row) => {
    if (invalidRange) return false;
    const timestamp = Date.parse(row.timestamp);
    if (startTime !== null && (!Number.isFinite(timestamp) || timestamp < startTime)) return false;
    if (endTime !== null && (!Number.isFinite(timestamp) || timestamp > endTime)) return false;
    if (searchQuery && ![row.title, row.source_id, row.investigation_id].some((value) =>
      String(value || '').toLocaleLowerCase().includes(searchQuery))) return false;
    return fieldFilters.every(([key, value]) => !value
      || (Array.isArray(row[key]) ? row[key].includes(value) : row[key] === value));
  };
  const rows = timeline.entries.filter(matches);
  const displayRows = sort === 'newest' ? [...rows].reverse() : rows;
  const untimedRows = timeline.untimed_entries.filter(matches);
  return { invalidRange, displayRows, untimedRows };
}

function renderAnalysisTimelineResults(timeline, results, exportButton, activeFilters, filterSummary) {
  const { invalidRange, displayRows, untimedRows } = filterAnalysisTimeline(
    timeline, state.analysisTimelineFilters, state.analysisTimelineSort,
  );
  const labels = {
    start_time: 'From', end_time: 'To', query: 'Search', investigation_id: 'Investigation',
    source_type: 'Source type', attribution: 'Attribution', attack_tactics: 'ATT&CK tactic',
    attack_techniques: 'ATT&CK technique',
  };
  const applied = Object.entries(state.analysisTimelineFilters).filter(([, value]) => value);
  filterSummary.textContent = applied.length ? `Filters (${applied.length} active)` : 'Filters';
  activeFilters.replaceChildren(...applied.map(([key, value]) =>
    analysisNode('span', `${labels[key] || key}: ${value}`, 'pill')));
  const exportRows = [...displayRows, ...untimedRows];
  exportButton.disabled = exportRows.length === 0;
  exportButton.onclick = () => {
    const columns = ['Timestamp', 'Attribution', 'Activity type', 'Title', 'Source ID', 'Investigation ID'];
    const csvCell = (value) => {
      let text = Array.isArray(value) ? value.join('; ') : String(value ?? '');
      if (/^[\u0000-\u0020]*[=+\-@]/.test(text)) text = "'" + text;
      return '"' + text.replace(/"/g, '""') + '"';
    };
    const lines = [columns, ...exportRows.map((row) => [
      row.timestamp,
      row.attribution,
      analysisLabel(row.category),
      row.title,
      row.source_id,
      row.investigation_id,
    ])].map((record) => record.map(csvCell).join(','));
    const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'soc-forge-timeline-' + new Date().toISOString().slice(0, 10) + '.csv';
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  };
  const list = analysisNode('div', undefined, 'analysis-timeline-list');
  if (invalidRange) {
    list.append(analysisEmpty('Invalid time window', 'Choose a start time that is not later than the end time.'));
  } else if (!displayRows.length) {
    list.append(analysisEmpty('No timed activity', 'No chronological entries match the current filters.'));
  }
  list.prepend(analysisNode(
    'p',
    `Showing ${displayRows.length} of ${timeline.entries.length} timed entries. Time bounds use your browser's local time. Untimed activity remains below.`,
    'muted',
  ));
  appendAnalysisPages(list, displayRows, (row) => {
    const item = analysisNode('div', undefined, 'analysis-timeline-row');
    item.append(
      analysisNode('time', row.timestamp, 'mono'),
      analysisPill(row.attribution, 'attribution-' + row.attribution),
      analysisNode('span', analysisLabel(row.category)),
      analysisNode('strong', row.title, 'analysis-timeline-title'),
      analysisNode('span', row.source_id, 'mono muted'),
    );
    if (row.investigation_id) item.append(investigationButton(row.investigation_id));
    return item;
  });
  const untimed = analysisNode('details', undefined, 'analysis-untimed');
  untimed.append(analysisNode('summary', 'Untimed activity · ' + untimedRows.length));
  appendAnalysisPages(untimed, untimedRows, (row) =>
    analysisNode('div', row.title + ' · ' + row.source_id, 'analysis-compact-row'));
  results.replaceChildren(list, untimed);
}

function renderAnalysisHunts() {
  const target = document.querySelector('#analysisHunts');
  const summary = state.securityAnalysis?.hunts;
  if (!target || !summary) return;
  target.replaceChildren();
  const context = analysisNode('div', undefined, 'analysis-context-strip');
  context.append(analysisNode('strong', summary.mode === 'full' ? 'Existing pipeline Hunts' : 'Existing Hunts unavailable'), analysisNode('span', summary.mode === 'full' ? summary.hunt_count + ' current Hunt findings; exploration results remain ephemeral.' : 'OFFLINE preserves analyst projections but current pipeline Hunts require machine context.'));
  const list = analysisNode('div', undefined, 'analysis-list');
  if (summary.mode === 'offline') list.append(analysisEmpty('Machine context unavailable', 'Existing pipeline Hunt findings are unavailable, not zero. Entity, technique, and Investigation projections remain read-only and ephemeral.'));
  appendAnalysisPages(list, summary.hunts, (hunt) => {
    const item = analysisNode('article', undefined, 'analysis-list-row');
    item.append(analysisNode('strong', hunt.title), analysisNode('span', hunt.hunt_id + ' · ' + analysisLabel(hunt.severity) + ' · ' + hunt.evidence_count + ' evidence', 'mono muted'), analysisNode('p', hunt.summary));
    return item;
  });
  if (state.analysisTechniqueQuery) {
    const matches = state.securityAnalysis.attack.techniques.filter((row) => (row.technique_id || '').toLowerCase() === String(state.analysisTechniqueQuery).toLowerCase());
    const projection = analysisNode('section', undefined, 'analysis-projection');
    const heading = analysisNode('h3', 'Ephemeral technique projection · ' + state.analysisTechniqueQuery);
    heading.tabIndex = -1;
    projection.append(heading);
    if (!matches.length) projection.append(analysisEmpty('No explicit technique observations', 'This search was not saved and did not rerun detection.'));
    matches.forEach((row) => projection.append(analysisNode('p', row.technique_key + ' · ' + row.observation_count + ' observations')));
    const clear = analysisNode('button', 'Clear technique projection', 'link-button');
    clear.type = 'button';
    clear.addEventListener('click', () => {
      state.analysisTechniqueQuery = '';
      renderAnalysisHunts();
      document.querySelector('#analysis-tab-hunts')?.focus();
    });
    projection.append(clear);
    target.append(projection, context, list);
    return;
  }
  target.append(context, list);
}

function renderSecurityAnalysis() {
  if (!state.securityAnalysis) return;
  renderAnalysisMode();
  renderAnalysisOverview();
  renderAnalysisEntityDiscovery();
  renderAnalysisEntity();
  renderAnalysisAttack();
  renderAnalysisRelationships();
  renderAnalysisTimeline();
  renderAnalysisHunts();
  setAnalysisTab(state.analysisTab);
}

function showAnalysisError(error) {
  const target = document.querySelector('#analysisStatus');
  if (target) target.textContent = error.message;
}

function bindSecurityAnalysis() {
  document.querySelectorAll('[data-analysis-tab]').forEach((button) => {
    button.id = 'analysis-tab-' + button.dataset.analysisTab;
    button.addEventListener('click', () => setAnalysisTab(button.dataset.analysisTab));
    button.addEventListener('keydown', (event) => {
      const tabs = [...document.querySelectorAll('[data-analysis-tab]')];
      let index = tabs.indexOf(button);
      if (event.key === 'ArrowRight') index = (index + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') index = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') index = 0;
      else if (event.key === 'End') index = tabs.length - 1;
      else return;
      event.preventDefault(); tabs[index].focus(); setAnalysisTab(tabs[index].dataset.analysisTab);
    });
  });
  document.querySelector('#entityExplorerForm')?.addEventListener('submit', (event) => {
    event.preventDefault();
    searchAnalysisEntity(document.querySelector('#analysisEntityType').value, document.querySelector('#analysisEntityValue').value).catch(showAnalysisError);
  });
}
