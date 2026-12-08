from textwrap import TextWrapper

from soc_forge.ui.panels import error
from soc_forge.ui.screen import begin_screen
from soc_forge.ui.terminal import (
    ansi_safe_truncate,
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


def _case_identity(case, fallback_title):
    header = case.get("header", {})
    title = header.get("title", case.get("case_id", case.get("id", fallback_title)))
    threat = header.get("severity", case.get("threat_level", case.get("severity", "UNKNOWN")))
    score = header.get("score", case.get("risk_score", case.get("score", "N/A")))
    return title, threat, score


def _render_case_panel(title, rows, *, width, ansi, unicode):
    wrapper = TextWrapper(width=width - 4, break_on_hyphens=False)
    wrapped = []
    for row in rows:
        for line in strip_ansi(row).split("\n"):
            wrapped.extend(wrapper.wrap(line) or [""])
    return render_panel(wrapped, title=title, width=width, ansi=ansi, unicode=unicode)


def render_case_list(cases, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    style = {"width": width, "ansi": ansi, "unicode": unicode}
    sections = [render_section_header("View Cases", **style)]
    if not cases:
        sections.append(render_message_block(
            "warning", "No case file found yet. Run an analysis or simulation first.",
            width=width, ansi=ansi,
        ))

    for index, case in enumerate(cases, start=1):
        title, threat, score = _case_identity(case, f"CASE-{index:03}")
        sections.append(_render_case_panel(
            f"[{index}]", (title, f"Threat: {threat} | Score: {score}"), **style
        ))

    return "\n\n".join(sections)


def _case_timeline_row(item):
    if not isinstance(item, dict):
        return str(item)
    timestamp = item.get("timestamp", item.get("time", "Unknown time"))
    event = item.get(
        "event", item.get("description", item.get("rule_name", item.get("title", "Unknown event")))
    )
    return f"{timestamp} - {event}"


def _case_evidence_rows(evidence):
    for item in evidence:
        if isinstance(item, dict):
            yield from (f"{key}: {value}" for key, value in item.items())
            yield ""
        else:
            yield str(item)


def _case_preview(text, width, limit):
    wrapper = TextWrapper(width=width - 4, break_on_hyphens=False)
    lines = wrapper.wrap(" ".join(strip_ansi(text).split()))
    if len(lines) > limit:
        lines = lines[:limit]
        lines[-1] = ansi_safe_truncate(lines[-1] + "...", width - 4)
    return lines


def render_case_detail(case, *, width=None, ansi=None, unicode=True, brief=False):
    width = resolve_terminal_width(width)
    style = {"width": width, "ansi": ansi, "unicode": unicode}
    title, threat, score = _case_identity(case, "UNKNOWN CASE")
    identity = [title, f"Threat Level: {threat}", f"Risk Score: {score}"]
    for label, value in (
        ("Case ID", case.get("case_id") or case.get("id")),
        ("Status", case.get("status")),
        ("Owner", case.get("owner")),
    ):
        if value:
            identity.append(f"{label}: {value}")
    panels = [_render_case_panel("Case Details", identity, **style)]

    quality = case.get("case_quality")
    if not isinstance(quality, dict):
        quality = {}
    executive = quality.get("executive_summary") or case.get("executive_summary")
    summary = case.get("summary", case.get("analyst_summary", case.get("story", "")))
    findings = quality.get("key_findings")
    guidance = quality.get("containment_guidance") or case.get("containment_guidance")
    timeline = case.get("timeline", [])
    evidence = case.get("evidence", [])

    if brief:
        rows = _case_preview(executive or summary or "No case summary available.", width, 3)
        if isinstance(guidance, (list, tuple)) and guidance:
            rows.extend(_case_preview(f"Suggested review: {guidance[0]}", width, 2))
        rows.append(f"Timeline: {len(timeline or [])} · Evidence: {len(evidence or [])}")
        panels.append(_render_case_panel("Case Brief", rows, **style))
        return "\n\n".join(panels)

    if executive:
        panels.append(_render_case_panel("Executive Summary", (executive,), **style))
    elif summary:
        panels.append(_render_case_panel("Analyst Summary", (summary,), **style))

    for label, items in (("Key Findings", findings), ("Containment Guidance", guidance)):
        if isinstance(items, (list, tuple)) and items:
            panels.append(_render_case_panel(label, (f"- {item}" for item in items), **style))

    if executive and summary and executive != summary:
        panels.append(_render_case_panel("Analyst Summary", (summary,), **style))

    if timeline:
        panels.append(_render_case_panel("Timeline", map(_case_timeline_row, timeline), **style))

    if evidence:
        panels.append(_render_case_panel("Evidence", _case_evidence_rows(evidence), **style))

    mitre = case.get("mitre", case.get("mitre_techniques", []))
    if mitre:
        panels.append(_render_case_panel("MITRE Techniques", (f"- {item}" for item in mitre), **style))

    details = case.get("header", {}).get("details", {})
    recommendations = details.get(
        "recommended_actions", case.get("recommended_actions", case.get("recommendations", []))
    )
    if recommendations:
        panels.append(_render_case_panel(
            "Recommended Actions", (f"- {action}" for action in recommendations), **style
        ))

    return "\n\n".join(panels)
