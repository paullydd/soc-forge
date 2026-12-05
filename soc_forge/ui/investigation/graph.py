from soc_forge.ui.terminal import (
    render_breadcrumb,
    render_empty_state,
    render_message_block,
    render_metadata,
    render_panel,
    resolve_terminal_width,
)


def render_graph_overview(graph, case=None, *, width=None, ansi=None, unicode=True):
    graph = graph if isinstance(graph, dict) else {}
    nodes = graph.get("nodes", {})
    nodes = nodes if isinstance(nodes, dict) else {}
    edges = graph.get("edges", [])
    edges = edges if isinstance(edges, list) else []
    resolved = resolve_terminal_width(width)

    header = case.get("header") if isinstance(case, dict) else {}
    header = header if isinstance(header, dict) else {}
    case_id = (
        case.get("case_id") or header.get("case_id") or case.get("id")
        if isinstance(case, dict)
        else None
    )
    breadcrumb = render_breadcrumb(
        ("SOC-FORGE", "INVESTIGATIONS", case_id or "CASE", "ENTITY RELATIONSHIPS"),
        width=resolved,
        ansi=ansi,
        unicode=unicode,
    )

    entity_types = {}
    techniques = set()
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        entity_type = str(node.get("type") or "unknown")
        entity_types[entity_type] = entity_types.get(entity_type, 0) + 1
        for technique in node.get("techniques", ()):
            if technique:
                techniques.add(str(technique))

    type_summary = ", ".join(
        f"{kind}: {count}" for kind, count in sorted(entity_types.items())
    ) or "None"
    summary = render_panel(
        render_metadata(
            (
                ("Entities", len(nodes)),
                ("Relationships", len(edges)),
                ("ATT&CK references", len(techniques)),
                ("Entity types", type_summary),
            ),
            width=resolved - 4,
            ansi=ansi,
            wrap_values=True,
        ),
        title="GRAPH SUMMARY",
        width=resolved,
        ansi=ansi,
        unicode=unicode,
    )

    sections = [breadcrumb, "", summary]
    if not nodes:
        sections.extend(("", render_empty_state(
            "No entity relationships were found for this case.",
            width=resolved,
            ansi=ansi,
        )))
        return "\n".join(sections)

    preview_limit = 6
    entity_rows = []
    for entity_id, node in sorted(
        nodes.items(),
        key=lambda item: (
            str(item[1].get("type", "unknown")).lower()
            if isinstance(item[1], dict)
            else "unknown",
            str(item[0]).casefold(),
            str(item[0]),
        ),
    )[:preview_limit]:
        node = node if isinstance(node, dict) else {}
        entity_type = str(node.get("type") or "unknown").upper()
        event_count = node.get("events", 0)
        entity_rows.append(
            f"[{entity_type}] {entity_id} · {event_count} observed event(s)"
        )
    if len(nodes) > preview_limit:
        entity_rows.append(
            f"Showing {preview_limit} of {len(nodes)} entities; choose [1] to browse all."
        )
    sections.extend(("", render_panel(
        entity_rows,
        title="ENTITY SNAPSHOT",
        width=resolved,
        ansi=ansi,
        unicode=unicode,
    )))

    valid_edges = [edge for edge in edges if isinstance(edge, dict)]
    valid_edges.sort(
        key=lambda edge: (
            str(edge.get("source", "")).casefold(),
            str(edge.get("relationship", "")).casefold(),
            str(edge.get("target", "")).casefold(),
        )
    )
    if valid_edges:
        relationship_rows = [
            f"{edge.get('source', 'unknown')} --[{edge.get('relationship', 'related')}]--> {edge.get('target', 'unknown')}"
            for edge in valid_edges[:preview_limit]
        ]
        if len(valid_edges) > preview_limit:
            relationship_rows.append(
                f"Showing {preview_limit} of {len(valid_edges)}; choose [2] to review all relationships."
            )
        relationship_panel = render_panel(
            relationship_rows,
            title="RELATIONSHIP SNAPSHOT",
            width=resolved,
            ansi=ansi,
            unicode=unicode,
        )
    else:
        relationship_panel = render_panel(
            (render_empty_state(
                "No relationships were inferred from the current case evidence.",
                width=resolved - 4,
                ansi=ansi,
            ),),
            title="RELATIONSHIP SNAPSHOT",
            width=resolved,
            ansi=ansi,
            unicode=unicode,
        )
    sections.extend(("", relationship_panel, "", render_panel(
        render_message_block(
            "info",
            "Case-derived links are investigation pivots; they do not prove direct interaction.",
            width=resolved - 4,
            ansi=ansi,
        ).splitlines(),
        title="INTERPRETATION",
        width=resolved,
        ansi=ansi,
        unicode=unicode,
    )))
    return "\n".join(sections)


def graph_overview_panel(graph, case=None):
    print(render_graph_overview(graph, case))
