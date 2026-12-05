from textwrap import wrap

from soc_forge.core.entity_analyst import analyze_entity
from soc_forge.investigations.replay import describe_timeline_event
from soc_forge.ui.terminal import (
    render_message_block,
    render_panel,
    resolve_terminal_width,
    strip_ansi,
)


def _alert_summary(alert):
    if isinstance(alert, dict):
        rule_id = alert.get("rule_id", "N/A")
        title = alert.get("title", "Unknown alert")
        timestamp = alert.get("timestamp", "")
        return " | ".join(str(part) for part in [timestamp, rule_id, title] if part)
    return str(alert)


def _timeline_summary(item):
    if isinstance(item, dict):
        return f"{item.get('timestamp', 'Unknown')} | {describe_timeline_event(item)}"
    return str(item)


def render_entity_profile(profile, *, width=None, ansi=None, unicode=True):
    width = resolve_terminal_width(width)
    if not profile:
        return render_message_block("warning", "Entity profile not found.", width=width, ansi=ansi)

    def panel(title, rows):
        wrapped = []
        for row in rows:
            for line in strip_ansi(row).split("\n"):
                wrapped.extend(wrap(line, width=width - 4, break_on_hyphens=False) or [""])
        return render_panel(wrapped, title=title, width=width, ansi=ansi, unicode=unicode)

    analysis = analyze_entity(profile)
    reasoning = [f"- {item}" for item in analysis["reasoning"]]
    panels = [
        panel("Entity Profile", (
            f"Entity: {profile['id']}",
            f"Type: {profile.get('type', 'unknown')}",
            f"Risk: {profile.get('risk_level', 'LOW')}",
            f"Risk Score: {profile.get('risk_score', 0)}",
            f"Events: {profile.get('events', 0)}",
            f"Observed In: {profile.get('case_title', 'Unknown Case')}",
        )),
        panel("SOC-Forge Analyst", [
            f"Confidence: {analysis['confidence']}%",
            "",
            "Reasoning",
            *(reasoning or ["No high-confidence reasoning signals yet."]),
        ]),
        panel("Next Steps", (
            f"{index}. {item}"
            for index, item in enumerate(analysis["recommendations"], start=1)
        )),
    ]

    alerts = profile.get("alerts", [])
    if alerts:
        panels.append(panel("Evidence", (f"- {_alert_summary(alert)}" for alert in alerts)))

    techniques = profile.get("techniques", [])
    if techniques:
        panels.append(panel("Observed Techniques", (f"- {technique}" for technique in techniques)))

    connections = []
    for index, relationship in enumerate(profile.get("relationships", []), start=1):
        if connections:
            connections.append("")
        connections.extend((
            f"{index}. {relationship.get('related_entity')}",
            f"Relationship: {relationship.get('relationship')}",
            f"Direction: {relationship.get('direction')}",
        ))
        if relationship.get("evidence"):
            connections.append(f"Evidence: {relationship['evidence']}")
    panels.append(panel("Connected Entities", connections or ["No connected entities found."]))

    timeline = profile.get("timeline", [])
    if timeline:
        panels.append(panel("Timeline", (_timeline_summary(item) for item in timeline)))

    return "\n\n".join(panels)


def entity_profile_panel(profile):
    print(render_entity_profile(profile))
    if not profile:
        return []
    return [relationship.get("related_entity") for relationship in profile.get("relationships", [])]
