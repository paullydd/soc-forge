import analyst_console


def test_view_cases_wraps_titles_and_opens_selected_case(monkeypatch, capsys):
    title = "case-" + "x" * 80
    cases = [
        {"header": {"title": title, "severity": "high", "score": 95}},
        {"case_id": "CASE-004", "threat_level": "low", "risk_score": 10},
    ]
    opened = []
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "24")
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: None)
    monkeypatch.setattr(analyst_console, "load_cases", lambda: cases)
    monkeypatch.setattr(analyst_console, "open_case", opened.append)
    monkeypatch.setattr("builtins.input", lambda _prompt: "2")

    analyst_console.view_cases()

    assert len(opened) == 1
    assert opened[0] is cases[1]
    lines = capsys.readouterr().out.splitlines()
    assert all(len(line) <= 24 for line in lines)
    assert "\x1b" not in "".join(lines)
    assert [line.split()[1] for line in lines if line.startswith("┌")] == ["[1]", "[2]"]
    body = "".join(line.strip("│ ") for line in lines if line.startswith("│"))
    assert title in body
    assert "CASE-004" in body
    assert "Score: 95" in body


def test_view_cases_reports_invalid_selection_without_color(monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "24")
    monkeypatch.setattr(analyst_console, "clear_screen", lambda: None)
    monkeypatch.setattr(analyst_console, "load_cases", lambda: [{"case_id": "CASE-001"}])
    monkeypatch.setattr("builtins.input", lambda _prompt: "2")
    calls = []
    monkeypatch.setattr(analyst_console, "open_case", lambda case: calls.append(case))
    monkeypatch.setattr(analyst_console, "pause", lambda: calls.append("pause"))

    analyst_console.view_cases()

    assert calls == ["pause"]
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "ERROR: Invalid case\n       number." in output
    assert all(len(line) <= 24 for line in output.splitlines())
