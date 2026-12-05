import pytest

from soc_forge.ui.investigation.attack_path import render_attack_path
from soc_forge.ui.investigation_graph import graph_panel


@pytest.mark.parametrize(("width", "unicode", "separator"), [(24, False, "->"), (80, True, "↓")])
def test_attack_path_wraps_steps_in_source_order(width, unicode, separator, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    label = "long-host-" + "a" * 100
    case = {
        "attack_path": [{"type": "host", "label": f"\x1b[31m{label}\x1b[0m"}, "final step"],
        "attack_graph": {"nodes": ["fallback step"]},
    }

    output = render_attack_path(case, width=width, unicode=unicode)
    lines = output.splitlines()
    body = " ".join(line.strip("|│ ") for line in lines[1:-1])

    assert lines[0].startswith("┌" if unicode else "+")
    assert all(len(line) <= width for line in lines)
    assert "\x1b" not in output
    assert f"[HOST]{label}{separator}finalstep" in "".join(body.split())
    assert "fallback step" not in output


@pytest.mark.parametrize("attack_graph", [{"nodes": [{"title": "Fallback node"}]}, ["Fallback node"]])
def test_attack_path_uses_legacy_graph_shapes(attack_graph):
    output = render_attack_path({"attack_path": [], "attack_graph": attack_graph}, ansi=False)
    assert "Fallback node" in output
    assert "↓" not in output


def test_attack_path_empty_message_fits_minimum_width():
    output = render_attack_path({}, width=24, ansi=False)
    lines = output.splitlines()
    assert all(len(line) <= 24 for line in lines)
    assert "No attack path is available for this case." in " ".join(
        line.strip("│ ") for line in lines[1:-1]
    )


def test_legacy_graph_panel_prints_shared_attack_path(monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "80")
    case = {"attack_path": ["First step", "Second step"]}

    graph_panel({}, case)

    output = capsys.readouterr().out
    assert render_attack_path(case) in output
