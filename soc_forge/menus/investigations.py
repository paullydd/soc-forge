from textwrap import TextWrapper

from soc_forge.ui.panels import error
from soc_forge.ui.screen import begin_screen
from soc_forge.ui.terminal import (
    render_breadcrumb,
    render_grouped_menu,
    render_message_block,
    render_panel,
    render_section_header,
    resolve_terminal_width,
    strip_ansi,
)


def investigations_menu(
    pause,
    view_cases,
    workspace_controller=None,
):
    while True:
        begin_screen("INVESTIGATIONS")
        print(render_breadcrumb(("SOC-FORGE", "INVESTIGATIONS")))

        print()
        print(render_grouped_menu((
            ("Cases and Workspaces", (
                ("1", "View Cases"),
                ("2", "Investigation Workspaces"),
            )),
        )))

        choice = input("\nSelect option: ").strip()

        if choice == "1":
            view_cases()

        elif choice == "2":
            if workspace_controller is None:
                error("Investigation workspaces are unavailable.")
                pause()
            else:
                workspace_controller.run()

        elif choice == "0":
            return

        else:
            error("Invalid option.")
            pause()


def render_case_list(cases, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    style = {"width": width, "ansi": ansi, "unicode": unicode}
    sections = [render_section_header("View Cases", **style)]
    if not cases:
        sections.append(render_message_block(
            "warning", "No case file found yet. Run an analysis or simulation first.",
            width=width, ansi=ansi,
        ))

    wrapper = TextWrapper(width=width - 4, break_on_hyphens=False)
    for index, case in enumerate(cases, start=1):
        header = case.get("header", {})
        title = header.get("title", case.get("case_id", case.get("id", f"CASE-{index:03}")))
        threat = header.get("severity", case.get("threat_level", case.get("severity", "UNKNOWN")))
        score = header.get("score", case.get("risk_score", case.get("score", "N/A")))
        rows = (
            *wrapper.wrap(strip_ansi(title)),
            *wrapper.wrap(strip_ansi(f"Threat: {threat} | Score: {score}")),
        )
        sections.append(render_panel(rows, title=f"[{index}]", **style))

    return "\n\n".join(sections)
