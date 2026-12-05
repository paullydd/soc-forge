import pytest

from soc_forge.ui.investigation.relationships import (
    relationships_panel,
    render_relationship_detail,
    render_relationship_list,
)


@pytest.mark.parametrize("width", [24, 60, 80, 100])
def test_relationship_view_bounds_preview_and_wraps_detail(width, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    source = "host" * 28
    evidence = "observed " * 20 + "final marker\nsecond line"
    edge = {"source": source, "relationship": "observed_on", "target": "DC1", "evidence": evidence}

    preview = render_relationship_list([edge], width=width, unicode=False)
    detail = render_relationship_detail(edge, width=width, unicode=False)

    for output in (preview, detail):
        assert "\x1b" not in output
        assert all(len(line) <= width for line in output.splitlines())
    assert "| 1. host" in preview
    assert "final marker" not in preview
    detail_text = " ".join(line.strip("| ") for line in detail.splitlines())
    assert "final marker" in detail_text
    assert "second line" in detail_text
    assert "Target: DC1" in detail
    assert source in "".join(detail_text.split())


@pytest.mark.parametrize(
    ("choice", "expected"),
    [("2", "Source: alpha"), ("", None), ("3", "WARNING: Invalid relationship selection.")],
)
def test_relationship_selection_preserves_graph_order(choice, expected, monkeypatch, capsys):
    edges = [
        {"source": "zulu", "relationship": "related", "target": "DC1"},
        {"source": "alpha", "relationship": "related", "target": "DC2"},
    ]
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr("builtins.input", lambda _: choice)

    relationships_panel({"edges": edges})

    output = capsys.readouterr().out
    assert output.index("1. zulu") < output.index("2. alpha")
    if expected:
        assert expected in output
    if choice != "2":
        assert "Relationship Detail" not in output
    else:
        assert "No evidence attached to this relationship." in output


def test_empty_relationship_list_does_not_prompt(capsys):
    relationships_panel({})
    assert "No relationships found." in capsys.readouterr().out
