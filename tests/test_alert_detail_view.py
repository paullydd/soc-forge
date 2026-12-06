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

    def pause():
        calls.append("pause")
        assert render_alert_detail({}) in capsys.readouterr().out

    monkeypatch.setattr(analyst_console, "pause", pause)

    analyst_console.open_alert({})

    assert calls == ["clear", "pause"]
