from pathlib import Path

import pytest

from soc_forge.menus.architecture import render_architecture_notice
from soc_forge.ui.terminal import resolve_terminal_width, strip_ansi


def _callbacks(calls):
    return {
        name: (lambda selected=name: calls.append(selected))
        for name in ("view", "search")
    }


@pytest.mark.parametrize(
    ("inputs", "expected"),
    [
        (("7", "1", "0", "0"), "view"),
        (("7", "2", "0", "0"), "search"),
    ],
)
def test_detection_alert_explorer_remains_reachable(monkeypatch, capsys, inputs, expected):
    from soc_forge.menus import detection

    calls = []
    handlers = _callbacks(calls)
    choices = iter(inputs)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(choices))
    screens = []
    monkeypatch.setattr(detection, "begin_screen", screens.append)
    monkeypatch.setenv("COLUMNS", "80")

    detection.detection_menu(
        lambda: calls.append("pause"),
        handlers["view"],
        handlers["search"],
    )

    assert calls == [expected]

    assert screens == ["DETECTION", "ALERT EXPLORER", "ALERT EXPLORER", "DETECTION"]
    output = strip_ansi(capsys.readouterr().out)
    submenu = "\n".join(("ALERTS", "  [1] View Alerts", "  [2] Search Alerts", "", "  [0] Back"))
    assert output.count(submenu) == 2


def test_detection_menu_has_target_architecture_and_no_stale_labels(monkeypatch, capsys):
    from soc_forge.menus import detection

    monkeypatch.setattr("builtins.input", lambda _prompt="": "0")
    monkeypatch.setattr(detection, "begin_screen", lambda _title: None)
    monkeypatch.setenv("COLUMNS", "80")

    detection.detection_menu(*(lambda: None for _ in range(6)))

    output = strip_ansi(capsys.readouterr().out)
    assert output.splitlines()[2:] == [
        "DETECTION ENGINEERING",
        "  [1] Detection Overview",
        "  [2] Rule Catalog",
        "  [3] Detection Lab",
        "  [4] Detection Coverage",
        "  [5] Rule Explainability",
        "  [6] Detection Gaps",
        "",
        "DETECTION RESULTS",
        "  [7] Alert Explorer",
        "",
        "  [0] Back",
    ]


def test_analysis_menu_is_honest_and_legacy_reconstruction_remains_in_investigations(
    monkeypatch, capsys,
):
    from soc_forge.menus import analysis

    calls = []
    monkeypatch.setattr("builtins.input", lambda _prompt="": "0")
    monkeypatch.setattr(analysis, "begin_screen", lambda _title: None)
    monkeypatch.setenv("COLUMNS", "80")
    analysis.analysis_menu(
        lambda: calls.append("pause"),
    )

    output = strip_ansi(capsys.readouterr().out)
    assert "SECURITY ANALYSIS" in output
    assert "Threat Activity Overview" in output
    assert "Temporal Analysis" in output
    assert "Timeline Viewer Coming Soon" not in output
    assert "SOC Statistics Coming Soon" not in output
    assert calls == []
    workspace_view = (
        Path(__file__).parents[1] / "soc_forge/investigations/workspace_view.py"
    ).read_text()
    assert '"Investigation Replay (Read Only)"' in workspace_view
    assert '"Entity Relationship Explorer (Read Only)"' in workspace_view


def test_reporting_preserves_handlers_without_duplicate_handoff(monkeypatch, capsys):
    from soc_forge.menus import reporting

    calls = []
    choices = iter(("1", "2", "3", "4", "0"))
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(choices))
    monkeypatch.setattr(reporting, "begin_screen", lambda _title: None)
    monkeypatch.setenv("COLUMNS", "80")
    controller = type("Controller", (), {
        "report_center_run": lambda self: calls.append("report_center"),
        "investigation_report_run": lambda self: calls.append("investigation_report"),
        "executive_run": lambda self: calls.append("executive_summary"),
        "export_run": lambda self: calls.append("export_center"),
    })()
    reporting.reporting_menu(
        lambda: calls.append("pause"),
        controller,
    )

    assert calls == [
        "report_center", "investigation_report", "executive_summary", "export_center"
    ]
    output = strip_ansi(capsys.readouterr().out)
    assert [line for line in output.splitlines() if line.startswith("  [")] == [
        "  [1] Report Center",
        "  [2] Investigation Report",
        "  [3] Executive Summary",
        "  [4] Export Center",
        "  [0] Back",
    ] * 5
    assert "ATT&CK Coverage" not in output


def test_system_removes_demo_from_primary_navigation_and_preserves_about(monkeypatch, capsys):
    from soc_forge.menus import system

    calls = []
    choices = iter(("6", "0"))
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(choices))
    monkeypatch.setattr(system, "begin_screen", lambda _title: None)
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(system, "show_about", lambda: calls.append("about"))
    system.system_menu(
        lambda: calls.append("pause"),
    )

    assert calls == ["about", "pause"]
    output = strip_ansi(capsys.readouterr().out)
    assert "  [1] Platform Status" in output
    assert "  [6] About SOC-Forge" in output
    assert "Demo" not in output
    assert "Coming Soon" not in output


def test_informational_screen_is_bounded_read_only_and_color_independent(
    monkeypatch, tmp_path
):
    artifact = tmp_path / "state.json"
    artifact.write_bytes(b"unchanged")
    for width in (100, 80, 60, 10):
        rendered = render_architecture_notice(
            "ANALYSIS",
            "Entity Explorer",
            "Cross-investigation entity analysis is not implemented in this slice.",
            planned_scope=("host", "user", "IP", "process"),
            width=width,
            ansi=False,
        )
        assert "ENTITY EXPLORER" in rendered
        assert "No independent" in rendered
        assert all(
            len(line) <= resolve_terminal_width(width)
            for line in rendered.splitlines()
        )
    monkeypatch.setenv("NO_COLOR", "1")
    no_color = render_architecture_notice(
        "SYSTEM", "Environment", "Environment inspection is deferred."
    )
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "dumb")
    dumb = render_architecture_notice(
        "SYSTEM", "Environment", "Environment inspection is deferred."
    )
    ascii_output = render_architecture_notice(
        "SYSTEM",
        "Environment",
        "Environment inspection is deferred.",
        ansi=False,
        unicode=False,
    )
    assert strip_ansi(no_color) == no_color
    assert strip_ansi(dumb) == dumb
    assert "+" in ascii_output and "|" in ascii_output
    assert artifact.read_bytes() == b"unchanged"


def test_no_production_submenu_contains_coming_soon():
    root = Path(__file__).parents[1] / "soc_forge/menus"
    for name in ("detection.py", "analysis.py", "reporting.py", "system.py"):
        assert "Coming Soon" not in (root / name).read_text()
