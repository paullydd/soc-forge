import pytest

from soc_forge.ui.investigation.entity_browser import entity_browser_panel, render_entity_browser


@pytest.mark.parametrize("width", [24, 60, 80, 100])
def test_browser_bounds_labels_and_keeps_types_visible(width, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    nodes = {
        "\x1b[31mzulu-" + "x" * 150 + "\x1b[0m": {"type": "host"},
        "alpha": {"type": "user"},
    }

    output = render_entity_browser(nodes, width=width)
    lines = output.splitlines()

    assert all(len(line) <= width for line in lines)
    assert "\x1b" not in output
    assert lines[1].startswith("  [1] [HOST] zulu-")
    assert lines[1].endswith("...")
    assert lines[2] == "  [2] [USER] alpha"
    assert lines[-1] == "  [0] Back"


@pytest.mark.parametrize(("choice", "expected"), [
    ("1", "zulu-" + "x" * 150),
    ("2", "alpha"),
    ("0", None),
    ("", None),
    ("3", None),
    ("bad", None),
    ("²", None),
])
def test_browser_selection_returns_exact_id_in_graph_order(choice, expected, monkeypatch):
    graph = {"nodes": {"zulu-" + "x" * 150: {"type": "host"}, "alpha": {"type": "user"}}}
    monkeypatch.setattr("builtins.input", lambda _: choice)

    assert entity_browser_panel(graph) == expected


def test_empty_browser_does_not_prompt(capsys):
    assert entity_browser_panel({}) is None
    assert "No entities found." in capsys.readouterr().out
