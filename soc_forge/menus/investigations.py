from soc_forge.ui.panels import error
from soc_forge.ui.screen import begin_screen
from soc_forge.ui.terminal import render_breadcrumb, render_grouped_menu


def investigations_menu(
    pause,
    view_cases,
    workspace_controller=None,
):
    while True:
        begin_screen("INVESTIGATIONS")
        print(render_breadcrumb(("SOC-FORGE", "INVESTIGATIONS")))

        print()
        print(render_grouped_menu((
            ("Cases and Workspaces", (
                ("1", "View Cases"),
                ("2", "Investigation Workspaces"),
            )),
        )))

        choice = input("\nSelect option: ").strip()

        if choice == "1":
            view_cases()

        elif choice == "2":
            if workspace_controller is None:
                error("Investigation workspaces are unavailable.")
                pause()
            else:
                workspace_controller.run()

        elif choice == "0":
            return

        else:
            error("Invalid option.")
            pause()
