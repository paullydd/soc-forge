import shutil
import subprocess
from pathlib import Path

import pytest


STATIC = Path(__file__).resolve().parents[1] / "soc_forge" / "web" / "static"

# Exercise the shipped pager against the DOM operations it uses, without a server.
DOM = """
const assert = require('node:assert/strict');
class Element {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.listeners = new Map();
    this.disabled = false;
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  dispatch(name) { this.listeners.get(name)(); }
  focus() { document.activeElement = this; }
}
const document = { createElement: (tag) => new Element(tag) };
"""


def run_browser_script(script, source="query_workbench.js"):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for the web behavior check")
    sources = (source,) if isinstance(source, str) else source
    javascript = "\n".join((STATIC / name).read_text(encoding="utf-8") for name in sources)
    result = subprocess.run(
        [node, "-"],
        input=javascript + DOM + script,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_workbench_pages_jump_and_restore_the_current_row():
    run_browser_script("""
const target = new Element('div');
const visited = [];
let restore;
renderWorkbenchPages(target, 32, (rows, start, end, restorePage) => {
  restore = restorePage;
  for (let index = start; index < end; index += 1) rows.append(queryNode('button', '', index + 1));
}, { onPageChange: (page) => visited.push(page) });

const [controls, rows] = target.children;
const [previous, count, label, next] = controls.children;
const select = label.children[0];
assert.equal(count.textContent, 'Showing 1–15 of 32');
assert.equal(previous.disabled, true);
next.dispatch('click');
assert.equal(select.value, '1');
assert.equal(rows.children[0].textContent, '16');
select.value = '2';
select.dispatch('change');
assert.equal(count.textContent, 'Showing 31–32 of 32');
assert.equal(next.disabled, true);
assert.deepEqual(visited, [0, 1, 2]);

const row = rows.children[1];
target.replaceChildren(new Element('article'));
restore(row);
assert.deepEqual(target.children, [controls, rows]);
assert.equal(document.activeElement, row);
assert.equal(select.value, '2');
""")


@pytest.mark.parametrize(("length", "expected"), [(0, "No results"), (3, "Showing 1–3 of 3")])
def test_workbench_pages_omit_navigation_when_paging_is_unneeded(length, expected):
    run_browser_script(f"""
const target = new Element('div');
const ranges = [];
renderWorkbenchPages(target, {length}, (rows, start, end) => ranges.push([start, end]));
const [controls] = target.children;
assert.deepEqual(controls.children.map((child) => child.tagName), ['span']);
assert.equal(controls.children[0].textContent, {expected!r});
assert.deepEqual(ranges, {[[0, length]] if length else []});
""")


def test_investigation_tab_controls_reference_unique_panels():
    run_browser_script("""
const state = {};
const tabs = ['summary', 'findings'].map((value) => ({
  ...new Element('button'),
  setAttribute: Element.prototype.setAttribute,
  dataset: { investigationTab: value },
  classList: { toggle() {} },
}));
const panels = [
  { tab: 'summary' },
  { tab: 'summary', id: 'investigationEditForm' },
  { tab: 'summary', id: 'investigationNotes' },
  { tab: 'findings' },
].map(({ tab, id }) =>
  Object.assign(new Element('section'), { id, dataset: { investigationTabPanel: tab } }));
document.querySelectorAll = (selector) =>
  selector === '[data-investigation-tab-panel]' ? panels : tabs;

setInvestigationTab('summary');

assert.deepEqual(panels.map((panel) => panel.hidden), [false, false, false, true]);
assert.equal(new Set(panels.map((panel) => panel.id)).size, panels.length);
assert.deepEqual(tabs[0]['aria-controls'].split(' '), panels.slice(0, 3).map((panel) => panel.id));
assert.equal(tabs[1]['aria-controls'], panels[3].id);
setInvestigationTab('findings');
setInvestigationTab('summary');
assert.equal(panels[1].id, 'investigationEditForm');
assert.equal(panels[2].id, 'investigationNotes');
""", source="investigations.js")


def test_investigation_drilldown_focuses_destination_and_restores_trigger():
    run_browser_script("""
(async () => {
  const destination = new Element('button');
  const trigger = Object.assign(new Element('button'), { isConnected: true });
  const state = {};
  global.state = state;
  document.querySelectorAll = () => [];
  global.$ = () => ({ querySelector: () => destination });
  let back;
  setInvestigationTab('findings');

  await openInvestigationDrilldown(trigger, 'evidence', '#evidenceWorkspace', async (restore) => {
    back = restore;
    assert.equal(state.investigationTab, 'findings');
  });
  assert.equal(state.investigationTab, 'evidence');
  assert.equal(document.activeElement, destination);
  back();
  assert.equal(state.investigationTab, 'findings');
  assert.equal(document.activeElement, trigger);

  await openInvestigationDrilldown(trigger, 'evidence', '#evidenceWorkspace', async () => {
    setInvestigationTab('timeline');
  });
  assert.equal(state.investigationTab, 'timeline');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


def test_detection_drilldowns_restore_nested_alert_and_rule_context():
    run_browser_script("""
const state = {
  view: 'overview', detectionTab: 'overview',
  activeDetectionAlertId: 'previous-alert', detectionAlertPage: 2, detectionSeverity: 'high',
  activeDetectionRuleId: 'previous-rule', detectionRulePage: 1, detectionRuleFilter: 'triggered',
};
function setView(view) { state.view = view; }
const mounts = Object.fromEntries(
  ['#detectionAlerts', '#detectionRules', '#detectionBackButton'].map((id) => [id, new Element('div')]),
);
const alerts = mounts['#detectionAlerts'];
const rules = mounts['#detectionRules'];
const back = mounts['#detectionBackButton'];
Object.defineProperty(alerts, 'childNodes', { get: () => alerts.children });
Object.defineProperty(rules, 'childNodes', { get: () => rules.children });
document.querySelector = (selector) => mounts[selector];
document.querySelectorAll = () => [];
const commandLink = Object.assign(new Element('button'), { isConnected: true });
const ruleLink = Object.assign(new Element('button'), { isConnected: true });
const previousAlerts = new Element('article');
const previousRules = new Element('article');
alerts.append(previousAlerts);
rules.append(previousRules);

renderDetectionAlerts = (key) => {
  state.activeDetectionAlertId = key;
  state.detectionAlertPage = 0;
  alerts.replaceChildren(ruleLink);
};
renderDetectionRules = (key) => {
  state.activeDetectionRuleId = key;
  state.detectionRulePage = 0;
  rules.replaceChildren(new Element('article'));
};

openDetectionAlert('linked-alert', commandLink);
assert.equal(state.detectionTab, 'alerts');
assert.equal(back.textContent, 'Back to Command Center');
openDetectionRule('linked-rule', ruleLink);
assert.equal(state.detectionTab, 'rules');
assert.equal(back.textContent, 'Back to alerts');

returnFromDetectionDrilldown();
assert.equal(state.detectionTab, 'alerts');
assert.equal(state.activeDetectionRuleId, 'previous-rule');
assert.equal(state.detectionRulePage, 1);
assert.equal(rules.children[0], previousRules);
assert.equal(document.activeElement, ruleLink);

returnFromDetectionDrilldown();
assert.equal(state.view, 'overview');
assert.equal(state.activeDetectionAlertId, 'previous-alert');
assert.equal(state.detectionAlertPage, 2);
assert.equal(alerts.children[0], previousAlerts);
assert.equal(document.activeElement, commandLink);
assert.equal(back.hidden, true);
""", source="detection_workspace.js")


def test_investigation_source_return_restores_view_and_focus():
    run_browser_script("""
(async () => {
  const state = global.state = { view: 'operations', investigationTab: 'summary' };
  const back = new Element('button');
  const trigger = Object.assign(new Element('button'), { isConnected: true });
  global.$ = () => back;
  global.setView = (view) => { state.view = view; };
  document.querySelectorAll = () => [];
  const opened = [];
  openInvestigation = async (id) => {
    opened.push(id);
    state.activeInvestigation = { investigation: { investigation_id: id } };
    return true;
  };

  await openInvestigationFromView('INV-001', trigger, 'response', async () => {
    assert.equal(state.view, 'operations');
    opened.push('response detail');
  });
  assert.deepEqual(opened, ['INV-001', 'response detail']);
  assert.equal(state.view, 'investigations');
  assert.equal(state.investigationTab, 'response');
  assert.equal(back.textContent, 'Back to Operations Queue');
  assert.equal(document.activeElement, back);

  returnToInvestigationSource();
  assert.equal(state.view, 'operations');
  assert.equal(document.activeElement, trigger);
  assert.equal(back.hidden, true);

  openInvestigation = async () => { state.view = 'analysis'; return true; };
  await openInvestigationFromView('INV-002', trigger, 'findings', () => {
    assert.fail('A stale link must not open its detail');
  });
  assert.equal(state.view, 'analysis');
  assert.equal(back.hidden, true);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


@pytest.mark.parametrize("older_fails", [False, True])
def test_investigation_open_ignores_superseded_payloads_and_errors(older_fails):
    run_browser_script("""
(async () => {
  const state = global.state = { activeInvestigation: null };
  const requests = new Map();
  const rendered = [];
  const defer = (path) => new Promise((resolve, reject) => requests.set(path, { resolve, reject }));
  investigationRequest = (_, path) => defer(path);
  evidenceGet = defer;
  reasoningGet = defer;
  global.fetchResponseActions = defer;
  renderInvestigations = () => rendered.push(state.activeInvestigation.investigation.investigation_id);
  function finish(id, fail = false) {
    const base = '/api/investigations/' + id;
    requests.get(base).resolve({ investigation: { investigation_id: id } });
    for (const section of ['/evidence/selections', '/reasoning', '/findings', '/response-actions']) {
      const request = requests.get(base + section);
      if (fail && section === '/reasoning') request.reject(new Error('Stale request failed'));
      else request.resolve(id + section);
    }
  }

  const older = openInvestigation('OLDER');
  const newer = openInvestigation('NEWER');
  finish('NEWER');
  assert.equal(await newer, true);
  finish('OLDER', FAIL_OLDER);
  assert.equal(await older, false);
  assert.deepEqual(rendered, ['NEWER']);
  assert.equal(state.evidenceSelections, 'NEWER/evidence/selections');
  assert.equal(state.reasoningSummary, 'NEWER/reasoning');
  assert.equal(state.findings, 'NEWER/findings');
  assert.equal(state.responseActions, 'NEWER/response-actions');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""".replace("FAIL_OLDER", str(older_fails).lower()), source="investigations.js")


@pytest.mark.parametrize("switch_workspace", [False, True])
def test_conflict_refresh_applies_only_to_its_active_investigation(switch_workspace):
    run_browser_script("""
(async () => {
  const current = { investigation: { investigation_id: 'INV-001' }, revision: 1 };
  const fresh = { investigation: current.investigation, revision: 2 };
  const other = { investigation: { investigation_id: 'INV-002' }, revision: 1 };
  const state = global.state = { activeInvestigation: current };
  let finish;
  const response = new Promise((resolve) => { finish = resolve; });
  global.fetch = (path, options) => {
    assert.equal(path, '/api/investigations/INV-001');
    assert.equal(options.cache, 'no-store');
    return response;
  };
  loadInvestigationSummaries = async () => {};
  loadEvidenceSelections = async () => {};
  loadReasoning = async () => {};
  global.loadFindings = async () => {};
  global.loadResponseActions = async () => {};
  const renders = [];
  renderInvestigations = () => renders.push(state.activeInvestigation);

  const refresh = refreshInvestigationAfterConflict('INV-001');
  if (SWITCH_WORKSPACE) state.activeInvestigation = other;
  finish({ ok: true, json: async () => fresh });
  await refresh;

  assert.equal(state.activeInvestigation, SWITCH_WORKSPACE ? other : fresh);
  assert.deepEqual(renders, SWITCH_WORKSPACE ? [] : [fresh]);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""".replace("SWITCH_WORKSPACE", str(switch_workspace).lower()), source="investigations.js")


def test_report_selection_ignores_late_success_and_can_be_cleared():
    run_browser_script("""
(async () => {
  const state = global.state = {};
  const requests = new Map();
  const rendered = [];
  global.fetch = (path) => new Promise((resolve) => requests.set(path.split('/').pop(), resolve));
  document.querySelector = () => null;
  renderInvestigationReport = () => rendered.push(state.investigationReport?.investigation_id ?? null);

  const oldReport = loadInvestigationReport('OLD');
  const newReport = loadInvestigationReport('NEW');
  requests.get('NEW')({ ok: true, json: async () => ({ investigation_id: 'NEW' }) });
  await newReport;
  requests.get('OLD')({ ok: true, json: async () => ({ investigation_id: 'OLD' }) });
  await oldReport;
  assert.deepEqual(rendered, ['NEW']);

  const pending = loadInvestigationReport('PENDING');
  await loadInvestigationReport('');
  requests.get('PENDING')({ ok: false, json: async () => ({ error: 'Superseded error' }) });
  await pending;
  assert.deepEqual(rendered, ['NEW', null]);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source=("query_workbench.js", "reporting_system.js"))


def test_entity_search_ignores_a_superseded_error():
    run_browser_script("""
(async () => {
  const state = global.state = {};
  const requests = new Map();
  const rendered = [];
  global.fetch = (path) => new Promise((resolve) => {
    const params = new URLSearchParams(path.split('?')[1]);
    requests.set(params.get('value'), resolve);
  });
  document.querySelector = () => null;
  renderAnalysisEntity = () => rendered.push(state.analysisEntityResult.query);

  const older = searchAnalysisEntity('host', 'OLD');
  const newer = searchAnalysisEntity('host', 'NEW');
  requests.get('NEW')({ ok: true, json: async () => ({ query: 'NEW' }) });
  await newer;
  requests.get('OLD')({ ok: false, json: async () => ({ error: 'Superseded error' }) });
  await older;
  assert.deepEqual(rendered, ['NEW']);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source=("query_workbench.js", "security_analysis.js"))


def test_web_panel_keeps_latest_loading_and_error_feedback_local():
    run_browser_script("""
(async () => {
  const target = Object.assign(new Element('div'), { isConnected: true });
  const oldStatus = new Element('div');
  const status = new Element('div');
  const rendered = [];
  let finishOld;
  let failNew;
  const older = loadWebPanel(target, target, oldStatus, 'Loading older result…',
    () => new Promise((resolve) => { finishOld = resolve; }),
    (value) => rendered.push(value));
  assert.equal(target['aria-busy'], 'true');
  assert.equal(oldStatus.textContent, 'Loading older result…');

  const newer = loadWebPanel(target, target, status, 'Loading newer result…',
    () => new Promise((_, reject) => { failNew = reject; }),
    (value) => rendered.push(value));
  finishOld('old');
  await older;
  assert.equal(oldStatus.textContent, '');
  assert.equal(status.textContent, 'Loading newer result…');
  assert.equal(target['aria-busy'], 'true');

  failNew(new Error('Latest request failed'));
  await newer;
  assert.equal(status.textContent, 'Latest request failed');
  assert.equal(target['aria-busy'], 'false');
  assert.deepEqual(rendered, []);

  await loadWebPanel(target, target, status, 'Retrying…', async () => 'new',
    (value) => rendered.push(value));
  assert.equal(status.textContent, '');
  assert.deepEqual(rendered, ['new']);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""")


def test_replacing_a_pending_panel_with_a_form_cancels_its_result():
    run_browser_script("""
(async () => {
  const target = Object.assign(new Element('div'), { isConnected: true });
  const status = new Element('div');
  const form = new Element('form');
  let finish;
  const pending = loadWebPanel(target, target, status, 'Loading records…',
    () => new Promise((resolve) => { finish = resolve; }),
    () => assert.fail('Late results must not replace the form'));

  cancelWebPanelRequest(target);
  target.replaceChildren(form);
  assert.equal(target['aria-busy'], 'false');
  assert.equal(status.textContent, '');

  finish({});
  assert.equal(await pending, false);
  assert.deepEqual(target.children, [form]);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""")


def test_inline_analyst_form_keeps_values_after_failed_save_and_refocuses_trigger():
    run_browser_script("""
(async () => {
  const state = global.state = {
    activeInvestigation: { investigation: { investigation_id: 'INV-001' } },
    investigationTab: 'response',
  };
  const mount = Object.assign(new Element('div'), { querySelector: () => null, closest: () => null });
  const trigger = Object.assign(new Element('button'), { isConnected: true });
  const submitted = [];
  showAnalystForm(mount, trigger, 'Approve', [
    { name: 'author', label: 'Analyst/author' },
    { name: 'rationale', label: 'Transition rationale', multiline: true },
  ], async (values) => {
    submitted.push(values);
    if (submitted.length === 1) throw new Error('Retry this save');
  });
  const [form] = mount.children;
  form.isConnected = true;
  form.remove = () => mount.replaceChildren();
  const [, authorField, rationaleField, actions, status] = form.children;
  const author = authorField.children[0];
  const rationale = rationaleField.children[0];
  const submit = () => form.listeners.get('submit')({ preventDefault() {} });

  assert.equal(document.activeElement, author);
  await submit();
  assert.deepEqual(submitted, []);
  author.value = 'Analyst';
  rationale.value = 'Reviewed the evidence';
  await submit();
  assert.equal(status.textContent, 'Retry this save');
  assert.equal(actions.children[0].disabled, false);
  assert.equal(rationale.value, 'Reviewed the evidence');
  await submit();
  assert.deepEqual(submitted, [
    { author: 'Analyst', rationale: 'Reviewed the evidence' },
    { author: 'Analyst', rationale: 'Reviewed the evidence' },
  ]);
  assert.deepEqual(mount.children, []);
  assert.equal(document.activeElement, trigger);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


def test_inline_reasoning_decision_keeps_reference_choices_optional():
    run_browser_script("""
(async () => {
  global.asArray = (value) => Array.isArray(value) ? value : [];
  global.state = {
    activeInvestigation: { investigation: { hypotheses: [{ hypothesis_id: 'HYP-001' }] } },
    evidenceSelections: { analyst_selections: [{ reference_id: 'evidence-001' }] },
  };
  let fields;
  let submit;
  const requests = [];
  showReasoningForm = (_, title, formFields, save) => {
    assert.equal(title, 'Record decision');
    fields = formFields;
    submit = save;
  };
  saveReasoning = async (method, path, payload) => requests.push({ method, path, payload });

  recordWebDecision(new Element('button'));
  const type = fields.find((field) => field.name === 'decision_type');
  assert.deepEqual(type.options.map(([key]) => key), [
    'escalation', 'containment_recommendation', 'closure_rationale', 'investigative_conclusion',
  ]);
  const links = fields.slice(-2);
  assert.equal(links.every((field) => field.optional && field.options[0][0] === ''), true);
  const decision = {
    decision_id: 'DEC-001', decision_type: 'escalation',
    rationale: 'Reviewed the context', author: 'Analyst',
  };
  await submit({ ...decision, hypothesis_id: '', evidence_id: '' });
  await submit({ ...decision, hypothesis_id: 'HYP-001', evidence_id: 'evidence-001' });
  assert.deepEqual(requests, [
    { method: 'POST', path: '/reasoning/decisions', payload: {
      ...decision, hypothesis_ids: [], evidence_reference_ids: [],
    } },
    { method: 'POST', path: '/reasoning/decisions', payload: {
      ...decision, hypothesis_ids: ['HYP-001'], evidence_reference_ids: ['evidence-001'],
    } },
  ]);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


def test_inline_case_creation_keeps_optional_fields_and_loads_the_created_workspace():
    run_browser_script("""
(async () => {
  const state = global.state = { view: 'cases', caseDetailOpen: true, activeCaseId: 'CASE-001' };
  const trigger = Object.assign(new Element('button'), { isConnected: true });
  const form = new Element('div');
  const back = new Element('button');
  global.$ = (selector) => ({ '#caseInvestigationForm': form, '#backToInvestigationSourceButton': back })[selector];
  global.setView = (view) => { state.view = view; };
  document.querySelectorAll = () => [];
  let confirmed = false;
  global.window = { confirm: () => confirmed };
  let submit;
  showAnalystForm = (_, button, title, fields, submitValues) => {
    assert.equal(button, trigger);
    assert.equal(title, 'Create investigation');
    assert.deepEqual(fields.map((field) => [field.name, Boolean(field.optional)]), [
      ['investigation_id', false], ['title', true], ['owner', true],
    ]);
    submit = submitValues;
  };
  const created = { investigation: { investigation_id: 'INV-001' }, revision: 1 };
  const calls = [];
  investigationRequest = async (method, path, body) => {
    calls.push({ method, path, body });
    return created;
  };
  loadInvestigationSummaries = async () => {};
  openInvestigation = async (id, payload) => {
    assert.equal(id, 'INV-001');
    assert.equal(payload, created);
    state.activeInvestigation = payload;
    return true;
  };

  createInvestigationFromCase({ case_id: 'CASE-001' }, trigger);
  const values = { investigation_id: ' INV-001 ', title: '', owner: '' };
  assert.equal(await submit(values), false);
  assert.deepEqual(calls, []);
  confirmed = true;
  assert.equal(await submit(values), true);
  assert.deepEqual(calls, [{
    method: 'POST', path: '/api/investigations',
    body: { investigation_id: 'INV-001', case_ids: ['CASE-001'], title: '', owner: '' },
  }]);
  assert.equal(state.view, 'investigations');
  assert.equal(state.investigationTab, 'summary');
  assert.equal(back.textContent, 'Back to case details');
  assert.equal(document.activeElement, back);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


def test_investigation_reference_picker_preserves_existing_selections_and_updates_count():
    run_browser_script("""
const form = new Element('form');
const records = [{ id: 'E-1', title: 'First' }, { id: 'E-2', title: 'Second' }];
appendInvestigationReferencePicker(form, 'Evidence', 'evidence_ids',
  records, (record) => record.id, (record) => record.title, ['E-2']);

const [details] = form.children;
const [summary, fieldset] = details.children;
const [, firstLabel, secondLabel] = fieldset.children;
const [first, firstText] = firstLabel.children;
const [second] = secondLabel.children;
assert.equal(details.tagName, 'details');
assert.equal(first.name, 'evidence_ids');
assert.equal(firstText.textContent, 'First');
assert.equal(first.checked, false);
assert.equal(second.checked, true);
assert.equal(summary.textContent, 'Evidence (1 selected of 2)');
first.checked = true;
fieldset.dispatch('change');
assert.equal(summary.textContent, 'Evidence (2 selected of 2)');
""", source="investigations.js")


def test_canceling_an_investigation_edit_form_restores_the_previous_detail():
    run_browser_script("""
global.state = { activeInvestigation: { investigation: { investigation_id: 'INV-001' } },
  investigationTab: 'findings' };
global.cancelWebPanelRequest = () => {};
const target = Object.assign(new Element('div'), { isConnected: true });
Object.defineProperty(target, 'childNodes', { get: () => target.children });
const previous = new Element('article');
const trigger = Object.assign(new Element('button'), { isConnected: true });
const firstInput = new Element('input');
const form = Object.assign(new Element('form'), { querySelector: () => firstInput });
target.append(previous);
mountInvestigationForm(target, form, trigger, 'Save', '#viewFindingsButton', () => {
  assert.fail('Cancel must not submit the form');
});

assert.equal(document.activeElement, firstInput);
const [controls] = form.children;
const [, cancel] = controls.children;
cancel.dispatch('click');
assert.deepEqual(target.children, [previous]);
assert.equal(document.activeElement, trigger);
""", source="investigations.js")


def test_handoff_export_requires_acknowledgement_and_locks_controls_during_save():
    run_browser_script("""
(async () => {
  global.state = { activeInvestigation: {
    investigation: { investigation_id: 'INV-001' }, revision: 4,
  } };
  const ids = [
    'handoffWorkspace', 'handoffStatus', 'previewHandoffButton', 'inspectHandoffManifestButton',
    'validateHandoffButton', 'handoffExportForm', 'exportHandoffButton', 'handoffOutputRoot',
    'handoffOverwrite', 'handoffSensitiveAcknowledgement',
  ];
  const nodes = Object.fromEntries(ids.map((id) => [id, new Element('div')]));
  global.$ = (selector) => nodes[selector.slice(1)];
  nodes.handoffExportForm.querySelectorAll = () => [
    nodes.exportHandoffButton, nodes.handoffOutputRoot,
    nodes.handoffOverwrite, nodes.handoffSensitiveAcknowledgement,
  ];
  nodes.handoffOutputRoot.value = 'handoffs';
  nodes.handoffOverwrite.checked = true;
  nodes.handoffSensitiveAcknowledgement.checked = false;
  nodes.previewHandoffButton.disabled = true;
  const requests = [];
  let allowOverwrite = false;
  let finish;
  global.window = { confirm: () => allowOverwrite };
  investigationRequest = (method, path, payload) => {
    requests.push({ method, path, payload });
    return new Promise((resolve) => { finish = resolve; });
  };
  global.loadWebPanel = async (_scope, _target, status, message, read, render) => {
    status.textContent = message;
    render(await read());
  };
  let rendered;
  renderHandoffPayload = (title, payload) => { rendered = [title, payload]; };
  bindHandoffActions();
  const submit = () => nodes.handoffExportForm.listeners.get('submit')({ preventDefault() {} });

  submit();
  assert.match(nodes.handoffStatus.textContent, /acknowledge/);
  nodes.handoffSensitiveAcknowledgement.checked = true;
  submit();
  assert.equal(requests.length, 0);

  allowOverwrite = true;
  const saving = submit();
  submit();
  assert.equal(nodes.exportHandoffButton.disabled, true);
  assert.equal(nodes.validateHandoffButton.disabled, true);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0], {
    method: 'POST', path: '/api/investigations/INV-001/handoff/export',
    payload: { output_root: 'handoffs', overwrite: true,
      sensitive_data_acknowledged: true, expected_revision: 4 },
  });
  finish({ handoff_id: 'HANDOFF-001' });
  await saving;
  assert.deepEqual(rendered, ['Handoff Exported', { handoff_id: 'HANDOFF-001' }]);
  assert.equal(nodes.exportHandoffButton.disabled, false);
  assert.equal(nodes.validateHandoffButton.disabled, false);
  assert.equal(nodes.previewHandoffButton.disabled, true);
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
""", source="investigations.js")


def test_temporal_analysis_filters_keep_order_and_handle_untimed_entries():
    run_browser_script("""
const first = { timestamp: '2026-12-04T10:00:00Z', title: 'First alert', attribution: 'machine', attack_tactics: ['Execution'] };
const second = { timestamp: '2026-12-04T11:00:00Z', title: 'Second alert', attribution: 'machine', attack_tactics: ['Execution'] };
const note = { title: 'Untimed analyst note', attribution: 'analyst', attack_tactics: [] };
const timeline = { entries: [first, second], untimed_entries: [note] };

assert.deepEqual(filterAnalysisTimeline(timeline, {}, 'newest'), {
  invalidRange: false, displayRows: [second, first], untimedRows: [note],
});
assert.deepEqual(filterAnalysisTimeline(timeline, { attribution: 'analyst', query: 'ANALYST' }, 'oldest'), {
  invalidRange: false, displayRows: [], untimedRows: [note],
});
assert.deepEqual(filterAnalysisTimeline(timeline, { start_time: second.timestamp, attack_tactics: 'Execution' }, 'oldest'), {
  invalidRange: false, displayRows: [second], untimedRows: [],
});
assert.deepEqual(filterAnalysisTimeline(timeline, { start_time: second.timestamp, end_time: first.timestamp }, 'oldest'), {
  invalidRange: true, displayRows: [], untimedRows: [],
});
assert.deepEqual(timeline.entries, [first, second]);
""", source="security_analysis.js")


def test_workspace_list_search_matches_all_terms_across_fields():
    run_browser_script("""
assert.equal(matchesWorkspaceSearch('  OPEN  alice ', 'INV-001', 'Mixed Attack', 'Alice', 'open'), true);
assert.equal(matchesWorkspaceSearch('attack INV-001', 'INV-001', 'Mixed Attack', 'Alice', 'open'), true);
assert.equal(matchesWorkspaceSearch('alice closed', 'INV-001', 'Alice', 'open'), false);
assert.equal(matchesWorkspaceSearch('   ', null, undefined), true);
assert.equal(matchesWorkspaceSearch('unknown', null, undefined), false);
""")


def test_investigation_list_search_keeps_result_order():
    run_browser_script("""
global.state = { investigations: [
  { investigation_id: 'INV-003', title: 'Mixed Attack', owner: 'Alice', status: 'in_progress' },
  { investigation_id: 'INV-002', title: 'Other case', owner: 'Bob', status: 'closed' },
  { investigation_id: 'INV-001', title: 'Password spray', owner: 'Alice', status: 'in_progress' },
] };
global.$ = () => ({ value: 'alice in progress' });
assert.deepEqual(matchingInvestigationSummaries().map((item) => item.investigation_id), ['INV-003', 'INV-001']);
""", source=("query_workbench.js", "investigations.js"))
