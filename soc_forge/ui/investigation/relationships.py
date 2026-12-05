from textwrap import wrap

from soc_forge.ui.terminal import (
    render_message_block,
    render_panel,
    render_section_header,
    resolve_terminal_width,
    strip_ansi,
)


def render_relationship_list(edges, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    lines = [
        render_section_header(
            "Relationship Explorer", width=width, ansi=ansi, unicode=unicode
        )
    ]
    if not edges:
        lines.append(render_message_block(
            "warning", "No relationships found.", width=width, ansi=ansi
        ))
        return "\n".join(lines)

    rows = []
    for index, edge in enumerate(edges, start=1):
        rows.append(strip_ansi(
            f"{index}. {edge['source']} --[{edge['relationship']}]--> {edge['target']}"
        ))
        if edge.get("evidence"):
            rows.append(strip_ansi(f"Evidence: {edge['evidence']}"))
    lines.append(render_panel(rows, width=width, ansi=ansi, unicode=unicode))
    return "\n".join(lines)


def render_relationship_detail(edge, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    rows = []
    for label, value in (
        ("Source", edge.get("source")),
        ("Relationship", edge.get("relationship")),
        ("Target", edge.get("target")),
    ):
        rows.extend(wrap(
            strip_ansi(f"{label}: {value}"), width=width - 4, break_on_hyphens=False
        ))
    panels = [
        render_panel(rows, title="Relationship Detail", width=width, ansi=ansi, unicode=unicode)
    ]

    evidence = edge.get("evidence")
    if evidence:
        evidence_rows = []
        for line in strip_ansi(evidence).splitlines():
            evidence_rows.extend(wrap(
                line, width=width - 4, break_on_hyphens=False
            ) or [""])
        panels.append(render_panel(
            evidence_rows, title="Evidence", width=width, ansi=ansi, unicode=unicode
        ))
    else:
        panels.append(render_message_block(
            "warning", "No evidence attached to this relationship.", width=width, ansi=ansi
        ))
    return "\n\n".join(panels)


def relationships_panel(graph):
    edges = graph.get("edges", [])
    print(render_relationship_list(edges))
    if not edges:
        return

    choice = input("\nOpen relationship number for details, or press Enter to return: ").strip()
    if not choice:
        return

    if not choice.isdecimal() or not (1 <= int(choice) <= len(edges)):
        print(render_message_block("warning", "Invalid relationship selection."))
        return

    print(render_relationship_detail(edges[int(choice) - 1]))
