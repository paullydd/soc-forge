"""Display local development status and remember the last soc test run."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from time import monotonic

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


def git(*args: str) -> str:
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", *args],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
    except OSError:
        return ""
    return result.stdout.rstrip("\n") if result.returncode == 0 else ""


def receipt_path() -> Path | None:
    directory = git("rev-parse", "--absolute-git-dir")
    return Path(directory) / "soc-forge-last-test.json" if directory else None


def save_receipt(receipt: dict) -> None:
    path = receipt_path()
    if path is None:
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(receipt, stream)
        temporary.replace(path)
    except OSError:
        # Test execution and its exit status take precedence over recording.
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def load_receipt() -> dict:
    path = receipt_path()
    if path is None:
        return {}
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    fields = ("result", "scope", "elapsed", "completed", "commit")
    return receipt if isinstance(receipt, dict) and all(
        isinstance(receipt.get(field), str) for field in fields
    ) else {}


def run_tests(args: list[str]) -> int:
    mode = args[0] if args and args[0] in ("--compact", "--rich") else None
    test_args = args[1:] if mode else args
    console = Console() if sys.stdout.isatty() else None
    if mode == "--rich":
        reporter = ["--rich"]
        reporter_name = "Rich"
    elif mode == "--compact" or console is not None:
        reporter = ["-q", "-o", "console_output_style=count"]
        reporter_name = "Compact"
    else:
        reporter = ["-q"]
        reporter_name = "Concise"
    commit = git("rev-parse", "--short", "HEAD")
    scope = "Custom selection" if test_args else "Full suite"
    if console is not None:
        branch = git("branch", "--show-current") or ("Detached HEAD" if commit else "Unavailable")
        rows = [
            ("Scope", scope),
            ("Reporter", reporter_name),
            ("Branch", branch),
            ("Commit", commit or "Unknown"),
        ]
        if test_args:
            rows.append(("Pytest args", shlex.join(test_args)))
        if reporter_name == "Compact":
            rows.append(("Markers", ". passed   F failed   s skipped   E error"))
        console.print(status_panel(console, "SOC-FORGE  /  TEST RUN", rows, "bright_cyan"),
                      width=min(console.width, 104))

    started = monotonic()
    try:
        code = subprocess.call([sys.executable, "-m", "pytest", *reporter, *test_args])
    except KeyboardInterrupt:
        code = 130
    if code < 0:
        code = 128 - code
    elapsed = monotonic() - started
    minutes, centiseconds = divmod(round(elapsed * 100), 6000)
    wall_time = f"{minutes}:{centiseconds / 100:05.2f}"
    save_receipt({
        "result": "PASSED" if code == 0 else "INTERRUPTED" if code == 130 else f"EXIT {code}",
        "scope": scope,
        "elapsed": wall_time,
        "completed": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": commit,
    })
    if console is not None:
        title, accent = {
            0: ("PASSED", "bright_green"),
            1: ("FAILED", "bright_red"),
            130: ("INTERRUPTED", "bright_yellow"),
        }.get(code, (f"PYTEST EXIT {code}", "bright_yellow"))
        console.print(status_panel(console, f"SOC-FORGE  /  {title}", [
            ("Wall time", wall_time),
            ("Exit code", str(code)),
        ], accent), width=min(console.width, 104))
    return code


def printable(value: str) -> str:
    return "".join(char if char.isprintable() else " " for char in value)


def panel_border(console: Console) -> box.Box:
    return box.ROUNDED if console.is_terminal and os.environ.get("TERM") != "dumb" else box.ASCII


def status_panel(console: Console, title: str, rows: list[tuple[str, str]], accent: str) -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim")
    table.add_column(overflow="fold")
    for label, value in rows:
        table.add_row(label, Text(printable(value)))
    return Panel(table, title=title, title_align="left", box=panel_border(console), border_style=accent)


def dashboard() -> None:
    from release import current_version

    console = Console()
    width = min(console.width, 104)
    status = git("status", "--short", "--branch").splitlines()
    branch = status[0].removeprefix("## ") if status else "Unavailable"
    changes = status[1:]
    head = git("log", "-1", "--format=%h %s") or "No commits"
    release = git("describe", "--abbrev=0", "--tags", "--match", "v[0-9]*") or "None on this branch"
    receipt = load_receipt()

    git_card = status_panel(console, "WORKTREE / GIT", [
        ("Branch", branch),
        ("HEAD", head),
        ("Changes", f"{len(changes)} status entries" if changes else "Clean" if status else "Unavailable"),
        *[("", change) for change in changes[:8]],
        *([("", f"+ {len(changes) - 8} more · git status --short")] if len(changes) > 8 else []),
    ], "bright_cyan")
    result = receipt.get("result")
    test_card = status_panel(console, "LAST SOC TEST", [
        ("Result", result or "No local run recorded"),
        *([
            ("Scope", receipt["scope"]),
            ("Wall time", receipt["elapsed"]),
            ("Finished", receipt["completed"]),
            ("Start commit", receipt["commit"] or "Unknown"),
        ] if result else []),
    ], "bright_green" if result == "PASSED" else "bright_yellow" if result else "cyan")

    title = Text("SOC-FORGE  /  DEVELOPER DASHBOARD", style="bold bright_cyan")
    title.append(f"  v{current_version()}", style="dim")
    console.print(Panel(title, box=panel_border(console), border_style="bright_cyan", width=width))
    if width >= 88:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=3)
        grid.add_column(ratio=2)
        grid.add_row(git_card, test_card)
        console.print(grid, width=width)
    else:
        console.print(git_card, test_card, width=width)
    console.print(status_panel(console, "WORKFLOW", [
        ("Review", "git diff  •  git diff --cached"),
        ("Check", "soc check"),
        ("Test", "soc test <test-file>  •  soc test --rich"),
        ("Release", "soc release status  •  soc release check"),
        ("Push", "git push"),
        ("Latest tag", release),
    ], "bright_blue"), width=width)


if __name__ == "__main__":
    if sys.argv[1:2] == ["test"]:
        sys.exit(run_tests(sys.argv[2:]))
    dashboard()
