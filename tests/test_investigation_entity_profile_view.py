import pytest

from soc_forge.ui.investigation.entity_profile import entity_profile_panel, render_entity_profile


@pytest.mark.parametrize("width", [24, 60, 80, 100])
def test_profile_wraps_long_pivot_ids_and_evidence(width, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    entity_id = "host-" + "a" * 120
    related_id = "user-" + "b" * 120
    profile = {
        "id": f"\x1b[31m{entity_id}\x1b[0m",
        "type": "host",
        "relationships": [{
            "related_entity": related_id,
            "relationship": "observed_on",
            "direction": "outbound",
            "evidence": "event " * 25 + "final marker",
        }],
        "alerts": [{"rule_id": "SOCF-001", "title": "Sample alert"}],
        "techniques": ["T1059"],
        "timeline": [{"timestamp": "2026-07-16T16:07:28Z", "title": "Timeline marker"}],
    }

    output = render_entity_profile(profile, width=width, unicode=False)
    lines = output.splitlines()
    body = " ".join(line.strip("| ") for line in lines if line.startswith("|"))
    compact_body = "".join(body.split())

    assert lines[0].startswith("+- Entity Profile")
    assert all(len(line) <= width for line in lines)
    assert "\x1b" not in output
    assert entity_id in compact_body
    assert f"1.{related_id}" in compact_body
    for text in ("final marker", "SOCF-001", "Sample alert", "T1059", "Timeline marker"):
        assert text in body


def test_profile_panel_keeps_pivot_order_and_exact_values(monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    profile = {"id": "DC1", "relationships": [
        {"related_entity": "zulu"},
        {"related_entity": "alpha"},
        {"related_entity": "zulu"},
    ]}

    assert entity_profile_panel(profile) == ["zulu", "alpha", "zulu"]
    output = capsys.readouterr().out
    assert output.index("1. zulu") < output.index("2. alpha") < output.index("3. zulu")


def test_profile_panel_handles_missing_and_unconnected_entities(capsys):
    assert entity_profile_panel(None) == []
    assert "Entity profile not found." in capsys.readouterr().out
    assert entity_profile_panel({"id": "DC1"}) == []
    assert "No connected entities found." in capsys.readouterr().out
