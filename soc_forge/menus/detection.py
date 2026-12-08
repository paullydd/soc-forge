from datetime import timezone
from textwrap import TextWrapper

from soc_forge.menus.architecture import show_architecture_notice
from soc_forge.reconstruct.heuristics import parse_ts
from soc_forge.ui.panels import error
from soc_forge.ui.screen import begin_screen
from soc_forge.ui.terminal import (
    ansi_safe_truncate,
    render_badge,
    render_breadcrumb,
    render_grouped_menu,
    render_message_block,
    render_panel,
    render_section_header,
    resolve_terminal_width,
    strip_ansi,
)


def detection_menu(
    pause,
    view_alerts,
    search_alerts,
    show_detection_overview=None,
    show_rule_catalog=None,
    show_rule_explainability=None,
    detection_lab_controller=None,
    show_detection_coverage=None,
    show_detection_gaps=None,
):
    while True:
        begin_screen("DETECTION")
        print(render_breadcrumb(("SOC-FORGE", "DETECTION")))

        print()
        print(render_grouped_menu((
            ("Detection Engineering", (
                ("1", "Detection Overview"),
                ("2", "Rule Catalog"),
                ("3", "Detection Lab"),
                ("4", "Detection Coverage"),
                ("5", "Rule Explainability"),
                ("6", "Detection Gaps"),
            )),
            ("Detection Results", (("7", "Alert Explorer"),)),
        )))

        choice = input("\nSelect option: ").strip()

        if choice == "1":
            if show_detection_overview is not None:
                show_detection_overview()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Detection Overview",
                    "Detection Overview is unavailable in this console session. "
                    "Use Detection Lab and Alert Explorer for current workflows.",
                    pause,
                )
        elif choice == "2":
            if show_rule_catalog is not None:
                show_rule_catalog()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Rule Catalog",
                    "Rule Catalog is unavailable in this console session. Rules Only "
                    "Mode remains available through Detection Lab.",
                    pause,
                )
        elif choice == "3":
            if detection_lab_controller is not None:
                detection_lab_controller.run()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Detection Lab",
                    "Detection Lab is unavailable in this console session.",
                    pause,
                )
        elif choice == "4":
            if show_detection_coverage is not None:
                show_detection_coverage()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Detection Coverage",
                    "Detection Coverage is unavailable in this console session.",
                    pause,
                )
        elif choice == "5":
            if show_rule_explainability is not None:
                show_rule_explainability()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Rule Explainability",
                    "Rule Explainability is unavailable in this console session.",
                    pause,
                )
        elif choice == "6":
            if show_detection_gaps is not None:
                show_detection_gaps()
            else:
                show_architecture_notice(
                    "DETECTION",
                    "Detection Gaps",
                    "Detection Gaps is unavailable in this console session.",
                    pause,
                )
        elif choice == "7":
            alert_explorer(view_alerts, search_alerts, pause)
        elif choice == "0":
            return
        else:
            error("Invalid option.")
            pause()


def alert_explorer(view_alerts, search_alerts, pause):
    while True:
        begin_screen("ALERT EXPLORER")
        print(render_breadcrumb(("SOC-FORGE", "DETECTION", "ALERT EXPLORER")))
        print()
        print(render_grouped_menu((
            ("Alerts", (
                ("1", "View Alerts"),
                ("2", "Search Alerts"),
            )),
        )))
        choice = input("\nSelect option: ").strip()
        if choice == "1":
            view_alerts()
        elif choice == "2":
            search_alerts()
        elif choice == "0":
            return
        else:
            error("Invalid option.")
            pause()


def _render_alert_panel(title, rows, *, width, ansi, unicode):
    wrapper = TextWrapper(width=width - 4, break_on_hyphens=False)
    wrapped = []
    for row in rows:
        for line in strip_ansi(row).split("\n"):
            wrapped.extend(wrapper.wrap(line) or [""])
    return render_panel(wrapped, title=title, width=width, ansi=ansi, unicode=unicode)


def render_alert_list(
    alerts, *, title="View Alerts", empty_message="No alerts found yet.", summary=None,
    width=None, ansi=None, unicode=True,
):
    width = resolve_terminal_width(width)
    style = {"width": width, "ansi": ansi, "unicode": unicode}
    sections = [render_section_header(title, **style)]

    if not alerts:
        sections.append(render_message_block(
            "warning", empty_message, width=width, ansi=ansi
        ))
    elif summary:
        sections.append(render_message_block("info", summary, width=width, ansi=ansi))

    for index, alert in enumerate(alerts, start=1):
        severity = render_badge("severity", alert.get("severity", "unknown"), ansi=False)
        sections.append(_render_alert_panel(f"[{index}]", (
            f"{severity} {alert.get('title', 'Unknown alert')}",
            f"Rule: {alert.get('rule_id', 'unknown rule')}",
            f"Time: {alert.get('timestamp', 'unknown time')}",
            f"Source: {alert.get('_source_file')}",
        ), **style))

    return "\n\n".join(sections)


def _evidence_timing(evidence, window_minutes):
    rows = [f"Supporting records: {len(evidence)}"]
    if window_minutes is not None:
        rows.append(f"Correlation window: {window_minutes} min")
    timestamps = [
        parse_ts(item.get("timestamp")) if isinstance(item, dict) else None
        for item in evidence
    ]
    if len(timestamps) >= 2 and all(timestamp is not None for timestamp in timestamps):
        comparable = [
            timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
            for timestamp in timestamps
        ]
        rows.append(f"Observed span: {max(comparable) - min(comparable)}")
    return rows


def render_alert_detail(alert, *, width=None, ansi=None, unicode=True, brief=False):
    width = resolve_terminal_width(width)
    style = {"width": width, "ansi": ansi, "unicode": unicode}

    severity = render_badge("severity", alert.get("severity", "unknown"), ansi=False)
    summary = _render_alert_panel("Alert Details", (
        f"Rule ID: {alert.get('rule_id', 'N/A')}",
        f"Title: {alert.get('title', 'N/A')}",
        f"Severity: {severity}",
        f"Timestamp: {alert.get('timestamp', 'N/A')}",
        f"Risk Score: {alert.get('score', 'N/A')}",
        f"Status: {alert.get('status', 'N/A')}",
        f"Correlation: {alert.get('correlation_id', 'N/A')}",
        *([f"Source: {alert['_source_file']}"] if alert.get("_source_file") else []),
    ), **style)
    panels = [summary]

    details = alert.get("details")
    if not isinstance(details, dict):
        details = {}
    reason = details.get("message") or alert.get("message")
    evidence = details.get("evidence")
    evidence = evidence if isinstance(evidence, list) and evidence else []
    if brief:
        rows = []
        if reason:
            rows.append(ansi_safe_truncate(" ".join(strip_ansi(reason).split()), (width - 4) * 2))
        if evidence:
            rows.extend(_evidence_timing(evidence, details.get("window_minutes")))
        if rows:
            panels.append(_render_alert_panel("Alert Brief", rows, **style))
        return "\n\n".join(panels)
    if reason:
        panels.append(_render_alert_panel("Detection Context", (str(reason),), **style))

    detail_rows = [
        f"{key}: {value}" for key, value in details.items()
        if not (key == "message" and value)
        and not (evidence and key in ("evidence", "window_minutes"))
    ]
    if detail_rows:
        panels.append(_render_alert_panel("Details", detail_rows, **style))
    if evidence:
        evidence_rows = _evidence_timing(evidence, details.get("window_minutes"))
        evidence_rows.append("")
        for item in evidence:
            if isinstance(item, dict) and item:
                evidence_rows.append(" | ".join(
                    f"{field}: {field_value}" for field, field_value in item.items()
                ))
            else:
                evidence_rows.append(str(item))
        panels.append(_render_alert_panel("Evidence", evidence_rows, **style))

    mitre = alert.get("mitre")
    if mitre:
        panels.append(_render_alert_panel("MITRE Mapping", (
            " | ".join(str(value) for value in (
                item.get("technique_id") or item.get("id"),
                item.get("tactic"),
                item.get("technique"),
            ) if value) or "Mapping unavailable"
            for item in mitre
        ), **style))

    return "\n\n".join(panels)
