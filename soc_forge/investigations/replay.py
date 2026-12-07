import time
from typing import Any, Dict, List

from soc_forge.ui.screen import begin_screen
from soc_forge.ui.terminal import (
    render_badge,
    render_breadcrumb,
    render_empty_state,
    render_grouped_menu,
    render_metadata,
    render_panel,
    resolve_terminal_width,
)


def describe_timeline_event(event: Dict[str, Any]) -> str:
    if not isinstance(event, dict):
        return str(event)

    for key in ("description", "event", "title", "summary", "rule_name", "rule_id"):
        value = event.get(key)
        if value:
            return str(value)

    return "Unknown Event"


def _value(event: Any, key: str, default: str = "Unknown") -> str:
    if not isinstance(event, dict):
        return default
    value = event.get(key)
    return str(value) if value not in (None, "") else default


def replay_event_fields(event: Any) -> dict[str, str]:
    return {
        "timestamp": _value(event, "timestamp"),
        "type": _value(event, "event_type", _value(event, "type")),
        "description": describe_timeline_event(event),
    }


def _case_id(case: Dict[str, Any]) -> str:
    return str(case.get("case_id") or case.get("id") or "CASE")


def _event_screen(case, event, index, total):
    width = resolve_terminal_width()
    progress = round((index + 1) / total * 100) if total else 0
    fields = replay_event_fields(event)
    rows = render_metadata(
        (
            ("Case", _case_id(case)),
            ("Progress", f"Event {index + 1} of {total} ({progress}%)"),
            ("Timestamp", fields["timestamp"]),
            ("Type", fields["type"]),
            ("Case Status", render_badge("status", case.get("status", "New"))),
            ("Event", fields["description"]),
        ),
        width=width - 4,
        wrap_values=True,
    )
    controls = render_grouped_menu(
        (("PLAYBACK", (("N", "Next Event"), ("P", "Previous Event"), ("A", "Auto Play"), ("Q", "Back"))),),
        back_option=None,
        width=width,
    )
    return "\n".join(
        (
            render_breadcrumb(("SOC-FORGE", "INVESTIGATIONS", _case_id(case), "REPLAY")),
            "",
            render_panel(rows, title="CURRENT EVENT · READ ONLY", width=width),
            "",
            controls,
        )
    )


def replay_case(case: Dict[str, Any], clear_screen=None) -> None:
    timeline = case.get("timeline", [])

    if not timeline:
        begin_screen("INVESTIGATION REPLAY")
        print(render_empty_state("No timeline is available for this case."))
        input("\nPress Enter...")
        return

    index = 0

    while True:
        show_event(case, timeline, index, clear_screen)

        choice = input("\nSelect option: ").strip().lower()

        if choice == "n":
            if index < len(timeline) - 1:
                index += 1

        elif choice == "p":
            if index > 0:
                index -= 1

        elif choice == "a":
            auto_play(case, clear_screen)

        elif choice == "q":
            return


def show_event(case, timeline, index, clear_screen=None):
    event = timeline[index]
    begin_screen("INVESTIGATION REPLAY")
    print(_event_screen(case, event, index, len(timeline)))


def auto_play(case, clear_screen=None):
    timeline = case.get("timeline", [])

    if not timeline:
        begin_screen("INVESTIGATION REPLAY")
        print(render_empty_state("No timeline is available for this case."))
        input("\nPress Enter...")
        return

    visible_events: List[Any] = []
    width = resolve_terminal_width()

    for index, event in enumerate(timeline):
        visible_events.append(event)
        begin_screen("INVESTIGATION REPLAY")

        rows = []
        for event_index, visible_event in enumerate(visible_events):
            marker = "▶" if event_index == index else "✓"
            timestamp = _value(visible_event, "timestamp")
            description = describe_timeline_event(visible_event)
            rows.append(f"{marker} {event_index + 1:>3}  {timestamp}  {description}")

        print(
            render_breadcrumb(("SOC-FORGE", "INVESTIGATIONS", _case_id(case), "REPLAY"))
        )
        print()
        print(
            render_panel(
                rows,
                title=f"AUTO PLAY · EVENT {index + 1} OF {len(timeline)}",
                width=width,
            )
        )
        time.sleep(1)

    input("\nReplay complete. Press Enter...")
