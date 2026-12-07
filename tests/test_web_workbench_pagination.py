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
    result = subprocess.run(
        [node, "-"],
        input=(STATIC / source).read_text(encoding="utf-8") + DOM + script,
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
const panels = ['summary', 'summary', 'findings'].map((value) =>
  Object.assign(new Element('section'), { dataset: { investigationTabPanel: value } }));
document.querySelectorAll = (selector) =>
  selector === '[data-investigation-tab-panel]' ? panels : tabs;

setInvestigationTab('summary');

assert.deepEqual(panels.map((panel) => panel.hidden), [false, false, true]);
assert.equal(new Set(panels.map((panel) => panel.id)).size, panels.length);
assert.deepEqual(tabs[0]['aria-controls'].split(' '), panels.slice(0, 2).map((panel) => panel.id));
assert.equal(tabs[1]['aria-controls'], panels[2].id);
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
