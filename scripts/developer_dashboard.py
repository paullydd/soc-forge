"""Display local development status and remember the last soc test run."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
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


def checkout_snapshot() -> tuple[str, str]:
    """Fingerprint the commit, index, and visible working-tree contents."""
    head = git("rev-parse", "HEAD")
    if not head:
        return "", ""
    digest = hashlib.sha256()
    try:
        for args in (
            ("diff", "--cached", "HEAD"),
            ("diff",),
            ("ls-files", "--others", "--exclude-standard", "-z"),
        ):
            options = ("--no-color", "--no-ext-diff", "--no-textconv", "--binary") if args[0] == "diff" else ()
            data = subprocess.check_output(
                ["git", "--no-optional-locks", *args, *options, "--"],
                stderr=subprocess.DEVNULL,
            )
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)
        for name in data.split(b"\0")[:-1]:
            path = Path(os.fsdecode(name))
            metadata = path.lstat()
            digest.update(metadata.st_mode.to_bytes(8, "big"))
            if stat.S_ISLNK(metadata.st_mode):
                digest.update(os.fsencode(os.readlink(path)))
            elif stat.S_ISREG(metadata.st_mode):
                contents = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        contents.update(chunk)
                digest.update(contents.digest())
            else:
                return head, ""
    except (OSError, subprocess.CalledProcessError):
        return head, ""
    return head, digest.hexdigest()


def receipt_path(kind: str = "") -> Path | None:
    directory = git("rev-parse", "--absolute-git-dir")
    suffix = f"-{kind}" if kind else ""
    return Path(directory) / f"soc-forge-last-test{suffix}.json" if directory else None


def save_receipt(receipt: dict, kind: str) -> None:
    path = receipt_path(kind)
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


def load_receipt(kind: str = "") -> dict:
    path = receipt_path(kind)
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


def record_test_run(receipt: dict, kind: str) -> None:
    if kind == "full":
        if receipt["result"] == "INTERRUPTED":
            # Preserve a completed result recorded by an older dashboard.
            previous = load_receipt("full")
            if previous and previous["result"] != "INTERRUPTED" and not load_receipt("full-completed"):
                save_receipt(previous, "full-completed")
            if previous.get("result") == "PASSED" and not load_receipt("full-passed"):
                save_receipt(previous, "full-passed")
        else:
            save_receipt(receipt, "full-completed")
            if receipt["result"] == "PASSED":
                save_receipt(receipt, "full-passed")
    save_receipt(receipt, kind)


CHECK_MARKERS = {".": "✓", "F": "×", "s": "–", "E": "!"}
CHECK_OUTCOMES = (
    ("passed", "passed"), ("failed", "failed"), ("error", "error"),
    ("skipped", "skipped"), ("xfailed", "xfail"), ("xpassed", "xpass"),
)


def compact_worker(path: Path, use_symbols: bool, args: list[str]) -> int:
    import pytest

    class VerificationReport:
        @pytest.hookimpl(wrapper=True)
        def pytest_report_teststatus(self, report, config):
            status = yield
            if use_symbols and status:
                category, marker, word = status
                return category, CHECK_MARKERS.get(marker, marker), word
            return status

        @pytest.hookimpl(wrapper=True, tryfirst=True)
        def pytest_sessionfinish(self, session, exitstatus):
            result = yield
            terminal = session.config.pluginmanager.getplugin("terminalreporter")
            if terminal is not None:
                tally = {
                    label: len(terminal.stats.get(category, ()))
                    for category, label in CHECK_OUTCOMES
                }
                try:
                    path.write_text(json.dumps(tally), encoding="utf-8")
                except OSError:
                    pass
            return result

    # Match the local imports available in python -m pytest.
    sys.path.insert(0, os.getcwd())
    return pytest.main(args, plugins=[VerificationReport()])


def invoke_pytest(args: list[str], symbols: bool | None) -> tuple[int, dict]:
    def call(command: list[str]) -> int:
        try:
            code = subprocess.call([sys.executable, *command])
        except KeyboardInterrupt:
            return 130
        return 128 - code if code < 0 else code

    if symbols is None:
        return call(["-m", "pytest", *args]), {}
    with tempfile.TemporaryDirectory(prefix="soc-test-") as directory:
        report = Path(directory) / "verification.json"
        code = call([__file__, "compact-worker", str(report), "symbols" if symbols else "ascii", *args])
        try:
            tally = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            tally = {}
        return code, tally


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
    symbols = None
    if console is not None and reporter_name == "Compact":
        symbols = not console.options.ascii_only and os.environ.get("TERM") != "dumb"
    full_suite = not test_args and not os.environ.get("PYTEST_ADDOPTS", "").strip()
    scope = "Full suite" if full_suite else "Custom selection"
    kind = "full" if full_suite else "focused"
    start = checkout_snapshot()
    commit = git("rev-parse", "--short", start[0]) if start[0] else ""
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
        if symbols is not None:
            markers = CHECK_MARKERS if symbols else {key: key for key in CHECK_MARKERS}
            rows.append(("Markers", "   ".join(
                f"{markers[key]} {label}"
                for key, label in ((".", "passed"), ("F", "failed"), ("s", "skipped"), ("E", "error"))
            )))
        console.print(status_panel(console, "SOC-FORGE  /  VERIFICATION", rows, "bright_cyan"),
                      width=min(console.width, 104))

    started = monotonic()
    code, tally = invoke_pytest([*reporter, *test_args], symbols)
    elapsed = monotonic() - started
    minutes, centiseconds = divmod(round(elapsed * 100), 6000)
    wall_time = f"{minutes}:{centiseconds / 100:05.2f}"
    record_test_run({
        "result": "PASSED" if code == 0 else "INTERRUPTED" if code == 130 else f"EXIT {code}",
        "scope": scope,
        "elapsed": wall_time,
        "completed": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": commit,
        "snapshot": list(start) if start[1] and checkout_snapshot() == start else None,
    }, kind)
    if console is not None:
        title, accent = {
            0: ("PASSED", "bright_green"),
            1: ("FAILED", "bright_red"),
            130: ("INTERRUPTED", "bright_yellow"),
        }.get(code, (f"PYTEST EXIT {code}", "bright_yellow"))
        rows = [("Wall time", wall_time), ("Exit code", str(code))]
        separator = " · " if symbols else " | "
        counts = separator.join(
            f"{count} {'errors' if label == 'error' and count != 1 else label}"
            for label, count in tally.items() if count
        )
        if counts:
            rows.insert(0, ("Checks", counts))
        console.print(status_panel(console, f"SOC-FORGE  /  {title}", rows, accent),
                      width=min(console.width, 104))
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


def freshness(receipt: dict, snapshot: tuple[str, str]) -> str:
    recorded = receipt.get("snapshot")
    commit = receipt.get("commit")
    if commit and snapshot[0] and not snapshot[0].startswith(commit):
        return "Checkout changed"
    if not recorded or not snapshot[1]:
        return "Unverified"
    return "Matches checkout" if recorded == list(snapshot) else "Checkout changed"


def test_panel(console: Console, snapshot: tuple[str, str]) -> Panel:
    legacy = load_receipt()
    rows = []
    for kind, label in (("full", "Full suite"), ("focused", "Focused")):
        receipt = load_receipt(kind)
        if not receipt and legacy.get("scope") == ("Full suite" if kind == "full" else "Custom selection"):
            receipt = legacy
        if not receipt:
            rows.append((label, "No local run recorded"))
            continue
        finished = receipt["completed"]
        try:
            finished = datetime.fromisoformat(finished).astimezone().strftime("%b %d %H:%M")
        except ValueError:
            pass
        rows.extend([
            (label, f"{receipt['result']} · {receipt['elapsed']}"),
            ("  Tested", f"{receipt['commit'] or 'Unknown'} · {finished}"),
            ("  Status", freshness(receipt, snapshot)),
        ])
        if kind == "full" and receipt["result"] != "PASSED":
            passed = load_receipt("full-passed")
            if passed:
                rows.append(("  Last pass", f"{passed['commit'] or 'Unknown'} · {freshness(passed, snapshot)}"))
    return status_panel(console, "TEST READINESS", rows, "bright_cyan")


def preflight() -> int:
    console = Console()
    rows: list[tuple[str, str]] = []
    next_steps: list[str] = []
    start = checkout_snapshot()

    def check(label: str, command: list[str], remedy: str) -> None:
        result = subprocess.run(command, capture_output=True, text=True, errors="replace")
        rows.append((label, "PASS" if result.returncode == 0 else "FAIL"))
        if result.returncode:
            rows.extend(("", line) for line in (result.stderr + result.stdout).splitlines())
            next_steps.append(remedy)

    root = Path(__file__).resolve().parent
    shell = str(root / "soc")
    check("Local checks", [shell, "check"], "Run soc check and fix the reported issues.")
    check("Release version", [sys.executable, str(root / "release.py"), "check"],
          "Run soc release check and synchronize the version references.")

    branch = git("branch", "--show-current")
    status = git("status", "--short", "--branch").splitlines()
    upstream = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
    if not status:
        rows.append(("Worktree", "UNAVAILABLE"))
        next_steps.append("Run git status and resolve the Git error.")
    elif len(status) > 1:
        rows.append(("Worktree", f"CHANGES PENDING · {len(status) - 1} status entries"))
        next_steps.append("Review git status, commit the intended changes, then retest the new commit.")
    else:
        rows.append(("Worktree", "Clean"))

    if not branch:
        rows.append(("Upstream", "No current branch"))
        next_steps.append("Switch to the branch you intend to push.")
    elif not upstream:
        rows.append(("Upstream", "No upstream configured"))
        next_steps.append("Choose an upstream for this branch and rerun preflight.")
    else:
        distance = git("rev-list", "--left-right", "--count", "HEAD...@{upstream}").split()
        if len(distance) == 2:
            ahead, behind = map(int, distance)
            rows.append(("Upstream", f"{upstream} · {ahead} ahead · {behind} behind (local refs)"))
            if behind:
                next_steps.append("Review the upstream changes and integrate them before pushing.")
        else:
            rows.append(("Upstream", f"{upstream} · comparison unavailable"))
            next_steps.append("Run git status and verify the upstream comparison.")
        check("Commit whitespace", ["git", "--no-optional-locks", "diff", "--check", f"{upstream}...HEAD", "--"],
              "Review git diff --check @{upstream}...HEAD and fix the reported whitespace issues.")

    latest = load_receipt("full")
    interrupted = latest.get("result") == "INTERRUPTED"
    receipt = load_receipt("full-completed") if interrupted else latest
    snapshot = checkout_snapshot()
    if start != snapshot:
        rows.append(("Full suite", "UNVERIFIED · checkout changed during preflight"))
        next_steps.append("Rerun soc preflight after your edits settle.")
    elif receipt.get("result") == "PASSED" and freshness(receipt, snapshot) == "Matches checkout":
        rows.append(("Full suite", f"PASS · {receipt['elapsed']} wall time · matches checkout"))
    else:
        result = f"{receipt['result']} · {freshness(receipt, snapshot)}" if receipt else "No verified full-suite receipt"
        rows.append(("Full suite", result))
        next_steps.append("Run soc test --compact on the commit you intend to push.")

    if interrupted:
        rows.append(("Latest attempt", "INTERRUPTED"))
    rows.extend(("Next" if index == 0 else "", step) for index, step in enumerate(next_steps))
    verdict = "NEEDS ATTENTION" if next_steps else "READY FOR REVIEW"
    rows.insert(0, ("Status", verdict))
    console.print(status_panel(console, "SOC-FORGE / PREFLIGHT", rows,
                               "bright_yellow" if next_steps else "bright_green"),
                  width=min(console.width, 104))
    return 1 if next_steps else 0


def github_run(repo: str, workflow: str, *filters: str) -> str:
    try:
        result = subprocess.run(
            ["gh", "run", "list", "--repo", repo, "--workflow", workflow,
             "--limit", "1", "--json", "status,conclusion,url", *filters],
            capture_output=True, text=True, timeout=8,
            env={**os.environ, "GH_PROMPT_DISABLED": "1"},
        )
    except FileNotFoundError:
        return "GitHub CLI unavailable"
    except subprocess.TimeoutExpired:
        return "GitHub request timed out"
    except OSError:
        return "GitHub CLI could not run"
    if result.returncode:
        return "GitHub lookup failed · check gh auth status and network"
    try:
        runs = json.loads(result.stdout)
        if not runs:
            return "No matching run"
        run = runs[0]
        state = run["conclusion"] or run["status"]
        return f"{state.upper().replace('_', ' ')} · {run['url']}"
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return "GitHub returned an unexpected response"


def ci_panel(console: Console, head: str, tag: str) -> Panel:
    remote = git("remote", "get-url", "origin").removesuffix(".git")
    match = re.fullmatch(r"(?:https?://github\.com/|git@github\.com:|ssh://git@github\.com/)([\w.-]+/[\w.-]+)", remote)
    if not match:
        rows = [("Origin", "No GitHub.com repository configured")]
    else:
        repo = match[1]
        tag_commit = git("rev-parse", f"{tag}^{{commit}}") if tag else ""
        rows = [
            ("Repository", repo),
            ("CI · HEAD", github_run(repo, "ci.yml", "--commit", head) if head else "No local commit"),
            ("Tag", tag or "No reachable version tag"),
            ("Release", github_run(repo, "release.yml", "--branch", tag, "--commit", tag_commit,
                                   "--event", "push") if tag_commit else "No reachable version tag"),
        ]
    return status_panel(console, "GITHUB WORKFLOWS", rows, "bright_magenta")


def dashboard(show_ci: bool = False) -> None:
    from release import current_version

    console = Console()
    width = min(console.width, 104)
    status = git("status", "--short", "--branch").splitlines()
    branch = status[0].removeprefix("## ") if status else "Unavailable"
    changes = status[1:]
    head = git("log", "-1", "--format=%h %s") or "No commits"
    tag = git("describe", "--abbrev=0", "--tags", "--match", "v[0-9]*")
    snapshot = checkout_snapshot()
    staged = sum(line[0] not in " ?" for line in changes)
    unstaged = sum(line[1] not in " ?" for line in changes)
    untracked = sum(line.startswith("??") for line in changes)
    distance = git("rev-list", "--count", f"{tag}..HEAD") if tag else ""

    git_card = status_panel(console, "WORKTREE / GIT", [
        ("Branch", branch),
        ("HEAD", head),
        ("Changes", f"{staged} staged · {unstaged} unstaged · {untracked} untracked"
         if changes else "Clean" if status else "Unavailable"),
        *[("", change) for change in changes[:8]],
        *([("", f"+ {len(changes) - 8} more · git status --short")] if len(changes) > 8 else []),
    ], "bright_cyan")
    test_card = test_panel(console, snapshot)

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
        ("Check", "soc check  •  soc preflight"),
        ("Test", "soc test <test-file>  •  soc test --rich"),
        ("Release", "soc release status  •  soc release check"),
        ("Push", "git push"),
        ("Latest tag", f"{tag} · {distance} {'commit' if distance == '1' else 'commits'} to HEAD" if distance else tag or "None on this branch"),
    ], "bright_blue"), width=width)
    if show_ci:
        console.print(ci_panel(console, snapshot[0], tag), width=width)


if __name__ == "__main__":
    if sys.argv[1:2] == ["preflight"]:
        parser = argparse.ArgumentParser(prog="soc preflight", description="Check local push readiness.")
        parser.parse_args(sys.argv[2:])
        sys.exit(preflight())
    if sys.argv[1:2] == ["test"]:
        sys.exit(run_tests(sys.argv[2:]))
    if sys.argv[1:2] == ["compact-worker"]:
        sys.exit(compact_worker(Path(sys.argv[2]), sys.argv[3] == "symbols", sys.argv[4:]))
    parser = argparse.ArgumentParser(prog="soc dashboard")
    parser.add_argument("--ci", action="store_true", help="Look up GitHub workflow status")
    dashboard(parser.parse_args().ci)
