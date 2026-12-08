import analyst_console
from soc_forge.menus.investigations import render_case_detail


def test_open_case_brief_and_full_details_wrap_and_pause_once(monkeypatch, capsys):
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

    def choose(_prompt):
        brief = capsys.readouterr().out
        assert "Case Brief" in brief
        assert "Timeline:" in brief and "Evidence:" in brief
        assert "Generated event" not in brief and "Analyst note" not in brief
        return "1"

    monkeypatch.setattr("builtins.input", choose)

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

    assert calls == ["clear", "clear", "pause"]


def test_generated_case_surfaces_identity_and_triage_before_timeline():
    case = {
        "case_id": "CASE-001",
        "status": "New",
        "owner": "Analyst",
        "summary": "Original case narrative",
        "case_quality": {
            "executive_summary": "Generated case brief",
            "key_findings": ["Unexpected login"],
            "containment_guidance": ["Check the approval record"],
        },
        "timeline": [{"time": "07:15", "title": "Login observed"}],
    }

    output = render_case_detail(case, width=48, ansi=False, unicode=False)

    for text in ("Case ID: CASE-001", "Status: New", "Owner: Analyst", "Generated case brief",
                 "Unexpected login", "Check the approval record", "Original case narrative"):
        assert text in output
    assert output.index("Executive Summary") < output.index("Key Findings")
    assert output.index("Containment Guidance") < output.index("Timeline")
    assert all(len(line) <= 48 for line in output.splitlines())

    case["summary"] = case["case_quality"]["executive_summary"]
    assert render_case_detail(case, width=48, ansi=False).count("Generated case brief") == 1


def test_case_brief_caps_long_summary_and_guidance():
    case = {
        "case_quality": {
            "executive_summary": "Long summary " * 50,
            "containment_guidance": ["Long review " * 50, "Second recommendation"],
        },
        "timeline": ["Timeline detail"] * 10,
        "evidence": ["Evidence detail"] * 20,
    }

    output = render_case_detail(case, width=42, ansi=False, unicode=False, brief=True)

    assert len(output.splitlines()) <= 14
    assert "Timeline: 10" in output and "Evidence: 20" in output
    assert "Second recommendation" not in output
    assert output.count("...") == 2
    assert all(len(line) <= 42 for line in output.splitlines())
