from soc_forge.ui.terminal import render_grouped_menu


def investigation_graph_menu():
    print()
    print(render_grouped_menu((
        ("Explore", (
            ("1", "View Entity Profiles"),
            ("2", "Relationship Explorer"),
            ("3", "View Attack Path"),
        )),
    )))
    return input("\nSelect option: ").strip()
