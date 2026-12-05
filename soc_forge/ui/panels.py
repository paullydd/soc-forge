from typing import Any, List, Tuple

from soc_forge.ui.colors import Colors
from soc_forge.ui.terminal import (
    ansi_safe_truncate,
    color_enabled,
    render_badge,
    render_divider,
    render_message_block,
    render_metadata,
    render_panel,
    render_section_header,
    render_warning,
    resolve_terminal_width,
    visible_length,
)


def visible_len(text: str) -> int:
    """Compatibility alias for the shared ANSI-aware width helper."""
    return visible_length(text)


def header(title: str, width: int = 64) -> None:
    print()
    print(render_panel((title,), width=width, accent=Colors.RED))


def section(title: str, width: int = 64) -> None:
    print()
    print(render_section_header(title, width=width))


def divider(width: int = 64) -> None:
    print(render_divider(width=width))


def info_panel(title: str, rows: List[Tuple[str, Any]], width: int = 64) -> None:
    resolved = resolve_terminal_width(width)
    content = render_metadata(
        rows,
        width=resolved - 4,
        wrap_values=True,
    )
    print()
    print(render_panel(content, title=title, width=resolved, accent=Colors.CYAN))


def progress_bar_line(label: str, percent: int, width: int = 30) -> None:
    percent = max(0, min(100, int(percent)))
    filled = int(width * percent / 100)
    empty = width - filled
    bar = "█" * filled + "░" * empty
    styled_bar = f"{Colors.GREEN}{bar}{Colors.RESET}" if color_enabled() else bar
    print(f"{label:<14} {styled_bar} {percent}%")


def menu_option(number: str, label: str) -> None:
    width = resolve_terminal_width()
    prefix = f"  [{number}] "
    prefix_visible = f"{Colors.BOLD}{prefix}{Colors.RESET}" if color_enabled() else prefix
    print(prefix_visible + ansi_safe_truncate(label, width - len(prefix)))


def warning(message: str) -> None:
    print(render_message_block("warning", message))


def error(message: str) -> None:
    print(render_message_block("error", message))


def success(message: str) -> None:
    print(render_message_block("success", message))


def menu_group(title: str) -> None:
    print()
    print(render_section_header(title))


def status_card(title: str, rows: List[Tuple[str, Any]], width: int = 64) -> None:
    info_panel(title, rows, width)


def metric_card(label: str, value: Any, icon: str = "", width: int = 24) -> None:
    title = f"{icon} {label}".strip()
    print()
    print(render_panel((value,), title=title, width=width, accent=Colors.CYAN))


def activity_feed(title: str, items: List[Any], width: int = 64, limit: int = 5) -> None:
    section(title, width)

    if not items:
        print(render_warning("No activity found.", width=width))
        return

    resolved = resolve_terminal_width(width)
    for item in items[:limit]:
        if isinstance(item, dict):
            timestamp = item.get("timestamp", "Unknown")
            name = item.get("title", item.get("description", "Activity"))
            severity = item.get("severity", "")
            parts = [str(timestamp)]
            if severity:
                parts.append(render_badge("severity", severity))
            parts.append(str(name))
            print(ansi_safe_truncate(" | ".join(parts), resolved))
        else:
            print(ansi_safe_truncate(f"- {item}", resolved))


def footer(message: str = "0 Back | Ctrl+C Exit", width: int = 64) -> None:
    resolved = resolve_terminal_width(width)
    print()
    print(render_divider(width=resolved))
    text = ansi_safe_truncate(message, resolved)
    centered = text.center(resolved)
    if color_enabled():
        print(f"{Colors.GRAY}{centered}{Colors.RESET}")
    else:
        print(centered)
