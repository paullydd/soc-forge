import shutil
import subprocess
from pathlib import Path

import pytest


WORKBENCH = (
    Path(__file__).resolve().parents[1]
    / "soc_forge" / "web" / "static" / "query_workbench.js"
)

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


def run_pager(script):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for the web pager behavior check")
    result = subprocess.run(
        [node, "-"],
        input=WORKBENCH.read_text(encoding="utf-8") + DOM + script,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_workbench_pages_jump_and_restore_the_current_row():
    run_pager("""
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
    run_pager(f"""
const target = new Element('div');
const ranges = [];
renderWorkbenchPages(target, {length}, (rows, start, end) => ranges.push([start, end]));
const [controls] = target.children;
assert.deepEqual(controls.children.map((child) => child.tagName), ['span']);
assert.equal(controls.children[0].textContent, {expected!r});
assert.deepEqual(ranges, {[[0, length]] if length else []});
""")
