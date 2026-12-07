function responseNode(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function responseBase() {
  const id = state.activeInvestigation?.investigation?.investigation_id;
  if (!id) throw new Error('Open an investigation first');
  return `/api/investigations/${encodeURIComponent(id)}/response-actions`;
}

function responseMessage(message, isError = false) {
  const target = $('#responseActionStatus');
  if (!target) return;
  target.textContent = message;
  target.classList.toggle('error-text', isError);
}

async function fetchResponseActions(path, fallback = 'Unable to load response actions') {
  const response = await fetch(path, { cache: 'no-store' });
  const payload = await response.json();
  if (!response.ok) throw new Error(investigationErrorMessage(payload, fallback));
  return payload;
}

async function loadResponseActions() {
  const current = state.activeInvestigation;
  if (!current) {
    state.responseActions = null;
    return;
  }
  const payload = await fetchResponseActions(responseBase());
  if (state.activeInvestigation === current) state.responseActions = payload;
}

function renderResponseActionCounts(counts = {}) {
  const target = $('#responseActionCounts');
  if (!target) return;
  target.replaceChildren();
  [
    ['Actions', counts.total || 0],
    ['Proposed', counts.proposed || 0],
    ['Approved', counts.approved || 0],
    ['In Progress', counts.in_progress || 0],
    ['Completed', counts.completed || 0],
    ['Dismissed', counts.dismissed || 0],
  ].forEach(([label, value]) => {
    const item = responseNode('div', undefined, 'evidence-count');
    item.append(responseNode('span', label, 'muted'));
    item.append(responseNode('strong', value));
    target.append(item);
  });
}

function responsePill(value, kind) {
  return responseNode('span', String(value).toUpperCase(), `pill response-${kind}-${value}`);
}

function renderResponseActionCard(action, restore) {
  const card = responseNode('article', undefined, 'workspace-record');
  const head = responseNode('div', undefined, 'record-head');
  head.append(responseNode('strong', action.action_id, 'mono'));
  let status = responsePill(action.status, 'status');
  head.append(status);
  head.append(responsePill(action.priority, 'priority'));
  card.append(head);
  card.append(responseNode('h4', action.title));
  card.append(responseNode('p', `${action.action_type} | Owner: ${action.owner}`));
  const button = responseNode('button', 'Open Action');
  button.type = 'button';
  button.addEventListener('click', () => {
    openResponseAction(action.action_id, (current) => {
      const updatedStatus = responsePill(current.status, 'status');
      status.replaceWith(updatedStatus);
      status = updatedStatus;
      restore(button);
      responseMessage('Response Actions');
    }).catch((error) => responseMessage(error.message, true));
  });
  card.append(button);
  return card;
}

async function listResponseActions() {
  const target = $('#responseActionWorkspace');
  if (!target) return;
  return loadWebPanel(target, target, $('#responseActionStatus'), 'Loading response actions…',
    () => fetchResponseActions(responseBase()), (payload) => {
      state.responseActions = payload;
      renderResponseActionList(target, payload.actions || []);
    });
}

function renderResponseActionList(target, actions) {
  if (!actions.length) {
    target.replaceChildren(responseNode('p', 'No response actions recorded.', 'muted'));
  } else {
    renderWorkbenchPages(target, actions.length, (rows, start, end, restore) => {
      for (const action of actions.slice(start, end)) {
        rows.append(renderResponseActionCard(action, restore));
      }
    });
  }
  renderResponseActionCounts(state.responseActions?.counts);
  responseMessage('Response Actions');
}

function responseField(form, label, name, options) {
  const wrapper = responseNode('label');
  wrapper.append(responseNode('span', label));
  let input;
  if (options) {
    input = document.createElement('select');
    options.forEach((value) => {
      const option = responseNode('option', value);
      option.value = value;
      input.append(option);
    });
  } else {
    input = document.createElement(name === 'description' || name === 'rationale' ? 'textarea' : 'input');
  }
  input.name = name;
  input.required = name !== 'action_id';
  wrapper.append(input);
  form.append(wrapper);
  return input;
}

function renderCreateResponseActionForm() {
  const target = $('#responseActionWorkspace');
  cancelWebPanelRequest(target);
  target.replaceChildren();
  const form = responseNode('form', undefined, 'workspace-form');
  responseField(form, 'Action ID (optional)', 'action_id');
  responseField(form, 'Title', 'title');
  responseField(form, 'Description', 'description');
  responseField(form, 'Action Type', 'action_type', ['containment', 'credential_action', 'host_action', 'network_action', 'collection', 'validation', 'monitoring', 'communication', 'other']);
  responseField(form, 'Priority', 'priority', ['', 'low', 'medium', 'high', 'critical']);
  responseField(form, 'Rationale', 'rationale');
  responseField(form, 'Owner', 'owner');
  responseField(form, 'Created By', 'created_by');
  const findings = responseNode('fieldset');
  findings.append(responseNode('legend', 'ACTIVE Findings'));
  (state.responseActions?.active_findings || []).forEach((finding) => {
    const label = responseNode('label');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = 'finding_ids';
    input.value = finding.finding_id;
    label.append(input, document.createTextNode(` ${finding.finding_id} | ${finding.title}`));
    findings.append(label);
  });
  form.append(findings);
  form.append(responseNode('p', 'SOC-Forge records analyst response workflow. It does not execute remediation.', 'evidence-warning'));
  const submit = responseNode('button', 'Create Action');
  submit.type = 'submit';
  form.append(submit);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const findingIds = data.getAll('finding_ids');
    if (!findingIds.length) {
      responseMessage('Select at least one ACTIVE Finding.', true);
      return;
    }
    const payload = Object.fromEntries(data.entries());
    payload.finding_ids = findingIds;
    payload.expected_revision = state.activeInvestigation.revision;
    if (!payload.action_id) delete payload.action_id;
    try {
      const created = await investigationRequest('POST', responseBase(), payload);
      state.activeInvestigation = created;
      await loadInvestigationSummaries();
      await loadResponseActions();
      renderInvestigations();
      responseMessage(`Action created: ${created.action.action_id}`);
    } catch (error) {
      responseMessage(error.message, true);
    }
  });
  target.append(form);
  responseMessage('Create Response Action');
}

function validResponseTransitions(status) {
  return {
    proposed: [['approved', 'Approve'], ['dismissed', 'Dismiss']],
    approved: [['in_progress', 'Start Work'], ['dismissed', 'Dismiss']],
    in_progress: [['completed', 'Complete'], ['dismissed', 'Dismiss']],
    completed: [],
    dismissed: [],
  }[status] || [];
}

async function openResponseAction(actionId, onBack = null) {
  const target = $('#responseActionWorkspace');
  if (!target) return false;
  return loadWebPanel(target, target, $('#responseActionStatus'), 'Loading response action…',
    () => fetchResponseActions(`${responseBase()}/${encodeURIComponent(actionId)}`, 'Unable to open response action'),
    (payload) => renderResponseActionDetail(target, payload, onBack), { propagateError: true });
}

function renderResponseActionDetail(target, payload, onBack) {
  const action = payload.action;
  target.replaceChildren();
  if (onBack) {
    const back = responseNode('button', 'Back to actions');
    back.type = 'button';
    back.addEventListener('click', () => onBack(action));
    target.append(back);
    back.focus();
  }
  const detail = responseNode('article', undefined, 'workspace-record');
  detail.append(responseNode('h3', `${action.action_id}: ${action.title}`));
  [
    ['Status', action.status], ['Priority', action.priority], ['Type', action.action_type],
    ['Description', action.description], ['Rationale', action.rationale], ['Owner', action.owner],
    ['Created By', action.created_by], ['Created', action.created_at], ['Updated', action.updated_at],
  ].forEach(([label, value]) => detail.append(responseNode('p', `${label}: ${value}`)));
  detail.append(responseNode('p', 'RESPONSE ACTIONS RECORD ANALYST-CONTROLLED WORK. SOC-FORGE DOES NOT EXECUTE THIS ACTION.', 'evidence-warning'));
  const controls = responseNode('div', undefined, 'workspace-actions');
  const transitionForm = responseNode('div');
  transitionForm.id = 'responseTransitionForm';
  validResponseTransitions(action.status).forEach(([targetStatus, label]) => {
    const button = responseNode('button', label);
    button.type = 'button';
    button.addEventListener('click', () => {
      showAnalystForm(transitionForm, button, label, [
        { name: 'author', label: 'Analyst/author' },
        { name: 'rationale', label: 'Transition rationale', multiline: true },
      ], async ({ author, rationale }) => {
        const current = state.activeInvestigation;
        const updated = await investigationRequest(
          'POST', `${responseBase()}/${encodeURIComponent(action.action_id)}/transition`,
          { target_status: targetStatus, author, rationale, expected_revision: current.revision },
        );
        if (state.activeInvestigation !== current) return;
        state.activeInvestigation = updated;
        await loadInvestigationSummaries();
        await loadResponseActions();
        if (state.activeInvestigation !== updated || !await openResponseAction(action.action_id, onBack)) return;
        renderResponseActionCounts(state.responseActions.counts);
        responseMessage(`Action moved from ${updated.transition.from_status} to ${updated.transition.to_status}.`);
      }, '#viewResponseActionsButton');
    });
    controls.append(button);
  });
  if (!controls.children.length) controls.append(responseNode('p', 'Lifecycle is read-only for this terminal action.', 'muted'));
  target.append(detail, controls, transitionForm);
  appendInvestigationRecords(target, 'Related Findings', payload.related_findings, (finding) => {
    const button = responseNode('button', `${finding.finding_id} | ${finding.lifecycle_state.toUpperCase()}`);
    button.type = 'button';
    button.addEventListener('click', async () => {
      try {
        const opened = await openFinding(finding.finding_id, null, () => {
          setInvestigationTab('response');
          button.focus();
        }, 'Back to response action');
        if (!opened || !button.isConnected) return;
        setInvestigationTab('findings');
        $('#findingWorkspace button')?.focus();
      } catch (error) {
        responseMessage(error.message, true);
      }
    });
    return button;
  }, 'No related findings.');
  appendInvestigationRecords(target, 'Transition History', action.transition_history, (item) => {
    const record = responseNode('div', undefined, 'workspace-record');
    record.append(responseNode('strong', `${item.from_status} → ${item.to_status}`));
    record.append(responseNode('p', `${item.author} | ${item.timestamp}`, 'muted'));
    record.append(responseNode('p', item.rationale));
    return record;
  }, 'No lifecycle transitions recorded.');
  responseMessage('Response Action Detail');
}

function bindResponseActionActions() {
  const view = $('#viewResponseActionsButton');
  const create = $('#createResponseActionButton');
  if (view) view.addEventListener('click', () => listResponseActions().catch((error) => responseMessage(error.message, true)));
  if (create) create.addEventListener('click', () => {
    if (!state.responseActions?.active_findings?.length) {
      responseMessage('No ACTIVE Findings are available for a response action.', true);
      return;
    }
    renderCreateResponseActionForm();
  });
}