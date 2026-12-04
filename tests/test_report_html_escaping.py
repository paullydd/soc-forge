from soc_forge.cases.builder import build_cases
from soc_forge.report.html_report import write_html_report


def test_report_escapes_attacker_controlled_command_value(tmp_path):
    payload = '<img src=x onerror="alert(1)">'
    alert = {
        "rule_id": "SOCF-012",
        "correlation_id": "case-1",
        "severity": "high",
        "timestamp": "2026-12-04T12:00:00Z",
        "title": "Suspicious process execution",
        "score": 80,
        "command": payload,
        "details": {"command": payload, "host": "HOST-01", "username": "analyst-test"},
        "event": {"command_line": payload},
    }
    output_path = tmp_path / "report.html"

    write_html_report(
        alerts=[alert],
        output_path=output_path,
        input_name="events.jsonl",
        cases=build_cases([alert], "events.jsonl"),
    )

    rendered = output_path.read_text(encoding="utf-8")
    assert payload not in rendered
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in rendered
