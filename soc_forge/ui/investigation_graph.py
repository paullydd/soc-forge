from soc_forge.ui.investigation.attack_path import attack_path_panel
from soc_forge.ui.investigation.graph import render_graph_overview


def graph_panel(graph, case=None):
    print(render_graph_overview(graph, case))
    if case:
        attack_path_panel(case)


def render_investigation_graph(graph):
    print(render_graph_overview(graph))
