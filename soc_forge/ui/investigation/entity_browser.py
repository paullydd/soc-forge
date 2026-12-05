from soc_forge.ui.terminal import (
    render_grouped_menu,
    render_message_block,
    render_screen_title,
    strip_ansi,
)


def render_entity_browser(nodes, *, width=None, ansi=None):
    if not nodes:
        title = render_screen_title("Entity Browser", width=width, ansi=ansi)
        message = render_message_block("warning", "No entities found.", width=width, ansi=ansi)
        return f"{title}\n\n{message}"

    options = (
        (index, strip_ansi(f"[{str(node.get('type') or 'unknown').upper()}] {entity_id}"))
        for index, (entity_id, node) in enumerate(nodes.items(), start=1)
    )
    return render_grouped_menu((("Entity Browser", options),), width=width, ansi=ansi)


def entity_browser_panel(graph):
    nodes = graph.get("nodes", {})
    print(render_entity_browser(nodes))
    if not nodes:
        return None

    entity_ids = list(nodes)
    choice = input("\nSelect entity: ").strip()
    if not choice.isdecimal():
        return None

    index = int(choice) - 1
    if not 0 <= index < len(entity_ids):
        return None

    return entity_ids[index]
