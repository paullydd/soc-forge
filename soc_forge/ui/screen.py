from soc_forge.ui.panels import footer
from soc_forge.ui.terminal import render_application_header


_active_clear_screen = None


def set_clear_screen(clear_screen_func):
    global _active_clear_screen
    _active_clear_screen = clear_screen_func


def clear():
    if _active_clear_screen:
        _active_clear_screen()


def screen_output(output_func):
    """Wrap output so each complete rendered screen starts at a clear boundary."""
    def output(rendered):
        clear()
        return output_func(rendered)
    return output


def begin_screen(_title: str) -> None:
    clear()
    print(render_application_header())


def end_screen(message: str = "Press Enter to return...") -> None:
    footer()
    input(f"\n{message}")

def show_detail(brief, full, *, read, output, pause=None, label="Full details"):
    """Open a read-only brief and reveal the complete record on request."""
    output(brief())
    while True:
        choice = read(f"\n[1] {label}\nEnter to return: ").strip()
        if choice in ("", "0"):
            return
        if choice == "1":
            output(full())
            if pause is None:
                read("\nPress Enter to return...")
            else:
                pause()
            return
        output("Invalid option.")
