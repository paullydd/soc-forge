from textwrap import TextWrapper

from soc_forge.ui.terminal import render_panel, resolve_terminal_width, strip_ansi


def _render_node(node):
    if isinstance(node, dict):
        label = node.get("label") or node.get("title") or node.get("stage") or node.get("id") or "Unknown step"
        node_type = node.get("type")
        if node_type:
            return f"[{str(node_type).upper()}] {label}"
        return str(label)
    return str(node)


def _attack_path_items(case):
    if not isinstance(case, dict):
        return []

    attack_path = case.get("attack_path")
    if attack_path:
        return attack_path

    attack_graph = case.get("attack_graph", [])
    if isinstance(attack_graph, dict):
        return attack_graph.get("nodes", [])

    return attack_graph


def render_attack_path(case, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    items = _attack_path_items(case)
    wrapper = TextWrapper(width=width - 4, break_on_hyphens=False)
    rows = []

    for index, item in enumerate(items or ()):
        if index:
            rows.append("↓" if unicode else "->")
        rows.extend(wrapper.wrap(strip_ansi(_render_node(item))) or [""])

    if not rows:
        rows = wrapper.wrap("No attack path is available for this case.")

    return render_panel(
        rows, title="Attack Path", width=width, ansi=ansi, unicode=unicode
    )


def attack_path_panel(case):
    print()
    print(render_attack_path(case))
