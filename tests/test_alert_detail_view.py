import pytest

import analyst_console
from soc_forge.menus.detection import render_alert_detail


@pytest.mark.parametrize("width", [24, 60, 100])
def test_alert_detail_wraps_telemetry_and_keeps_severity_text(width, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    long_id = "host-" + "x" * 120
    alert = {
        "rule_id": "SOCF-001",
        "severity": "high",
        "details": {"host": f"\x1b[31m{long_id}\x1b[0m", "note": "first line\nsecond line"},
        "mitre": [{"technique_id": "T1059", "tactic": "Execution", "technique": "Interpreter"}],
    }

    output = render_alert_detail(alert, width=width, unicode=False)
    lines = output.splitlines()
    body = " ".join(line.strip("| ") for line in lines if line.startswith("|"))

    assert lines[0].startswith("+- Alert Details")
    assert all(len(line) <= width for line in lines)
    assert "\x1b" not in output
    assert long_id in "".join(body.split())
    for text in ("SOCF-001", "[HIGH]", "second line", "T1059", "Execution", "Interpreter"):
        assert text in body


def test_open_alert_clears_displays_and_pauses_once(monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    calls = []
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: calls.append("clear"))
    monkeypatch.setattr("builtins.input", lambda _prompt: "1")

    def pause():
        calls.append("pause")
        assert render_alert_detail({}) in capsys.readouterr().out

    monkeypatch.setattr(analyst_console, "pause", pause)

    analyst_console.open_alert({})

    assert calls == ["clear", "clear", "pause"]


def test_view_alerts_wraps_rows_and_opens_selected_alert(monkeypatch, capsys):
    source = "alerts/" + "x" * 80
    alerts = [
        {"title": "Zulu alert", "severity": "high", "_source_file": source},
        {"title": "Alpha alert", "severity": "low"},
    ]
    opened = []
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "24")
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: None)
    monkeypatch.setattr(analyst_console, "load_all_alerts", lambda: alerts)
    monkeypatch.setattr(analyst_console, "open_alert", opened.append)
    monkeypatch.setattr("builtins.input", lambda _prompt: "2")

    analyst_console.view_alerts()

    assert len(opened) == 1
    assert opened[0] is alerts[1]
    lines = capsys.readouterr().out.splitlines()
    assert all(len(line) <= 24 for line in lines)
    assert "\x1b" not in "".join(lines)
    assert [line.split()[1] for line in lines if line.startswith("┌")] == ["[1]", "[2]"]
    body = "".join(line.strip("│ ") for line in lines if line.startswith("│"))
    assert source in body


def test_search_alerts_renders_filtered_list_and_opens_selected_result(monkeypatch, capsys):
    alerts = [
        {"title": "Zulu alert", "severity": "high"},
        {"title": "Skipped alert", "severity": "low"},
        {"title": "Alpha alert", "severity": "high"},
    ]
    choices = iter(("2", " HIGH ", "2"))
    opened = []
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: None)
    monkeypatch.setattr(analyst_console, "load_all_alerts", lambda: alerts)
    monkeypatch.setattr(analyst_console, "open_alert", opened.append)
    monkeypatch.setattr("builtins.input", lambda _prompt: next(choices))

    analyst_console.search_alerts()

    assert len(opened) == 1
    assert opened[0] is alerts[2]
    output = capsys.readouterr().out
    assert "  [2] Search by Severity" in output
    assert "SEARCH RESULTS" in output
    assert "Found 2 matching alert(s)." in output
    assert output.index("Zulu alert") < output.index("Alpha alert")
    assert "Skipped alert" not in output


def test_correlated_alert_renders_evidence_rows_and_stored_mitre_ids():
    alert = {
        "_source_file": "out/alerts.json",
        "details": {
            "host": "WS-ENG-01",
            "message": "Recorded detection context",
            "window_minutes": 15,
            "evidence": [
                {"rule_id": "SOCF-006", "timestamp": "2026-12-04T18:14:15Z"},
                {"rule_id": "SOCF-005", "timestamp": "2026-12-04T13:16:15-05:00"},
            ],
        },
        "mitre": [
            {"id": "T1053", "tactic": "Persistence", "technique": "Scheduled Task/Job"},
            {"id": "T1021", "tactic": "Lateral Movement", "technique": "Remote Services"},
            {"tactic": "Execution", "technique": "Interpreter"},
        ],
    }

    output = render_alert_detail(alert, width=80, ansi=False)

    assert "Source: out/alerts.json" in output
    assert output.count("Recorded detection context") == 1
    assert output.index("Detection Context") < output.index("─ Details ")
    assert "─ Evidence " in output
    assert "Supporting records: 2" in output
    assert "Correlation window: 15 min" in output
    assert "Observed span: 0:02:00" in output
    assert "rule_id: SOCF-006 | timestamp: 2026-12-04T18:14:15Z" in output
    assert "rule_id: SOCF-005 | timestamp: 2026-12-04T13:16:15-05:00" in output
    assert output.index("SOCF-006") < output.index("SOCF-005")
    assert "T1053 | Persistence | Scheduled Task/Job" in output
    assert "T1021 | Lateral Movement | Remote Services" in output
    assert "│ Execution | Interpreter" in output


def test_alert_evidence_does_not_infer_span_from_missing_timestamps():
    alert = {"details": {"evidence": [
        {"rule_id": "SOCF-006", "timestamp": "2026-12-04T18:14:15Z"},
        {"rule_id": "SOCF-005", "timestamp": "invalid"},
    ]}}

    output = render_alert_detail(alert, width=42, ansi=False, unicode=False)

    assert "Supporting records: 2" in output
    assert "invalid" in output
    assert "Observed span" not in output
    assert all(len(line) <= 42 for line in output.splitlines())
