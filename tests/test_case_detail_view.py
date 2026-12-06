import analyst_console


def test_open_case_wraps_detail_and_pauses_once(monkeypatch, capsys):
    identifier = "host-" + "x" * 60
    case = {
        "header": {
            "title": "Generated case",
            "severity": "high",
            "score": 90,
            "details": {"recommended_actions": ["Review sign-ins"]},
        },
        "analyst_summary": f"Observed on \x1b[31m{identifier}\x1b[0m\nSecond line",
        "timeline": [{"time": "07:15", "title": "Generated event"}],
        "evidence": [{"host": identifier}, "Analyst note"],
        "mitre_techniques": ["T1059"],
    }
    calls = []
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "24")
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: calls.append("clear"))

    def pause():
        calls.append("pause")
        lines = capsys.readouterr().out.splitlines()
        assert all(len(line) <= 24 for line in lines)
        assert "\x1b" not in "".join(lines)
        rows = [line.strip("│ ") for line in lines if line.startswith("│")]
        assert "".join(rows).count(identifier) == 2
        body = " ".join(rows)
        for text in (
            "Generated case", "Threat Level: high", "Risk Score: 90", "Second line",
            "07:15 - Generated event", "Analyst note", "T1059", "Review sign-ins",
        ):
            assert text in body

    monkeypatch.setattr(analyst_console, "pause", pause)

    analyst_console.open_case(case)

    assert calls == ["clear", "pause"]
