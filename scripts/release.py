#!/usr/bin/env python3
"""Prepare and validate SOC-Forge releases without pushing or publishing."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_PATTERN = re.compile(r'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$')
VERSION_FILES = {
    "pyproject.toml": [('version = "{version}"',)],
    "soc_forge/__init__.py": [('__version__ = "{version}"',)],
    "soc_forge/web/static/index.html": [('v{version}',)],
    ".github/workflows/ci.yml": [("== '{version}'",)],
    "tests/test_web_design_system.py": [('"v{version}"',)],
    "tests/test_packaging_release.py": [
        ('Version: {version}',),
        ('"version"] == "{version}"',),
    ],
    "README.md": [('Current release: **v{version}**',)],
    "docs/web_design.md": [('v{version} release identity',)],
    "docs/portfolio_overview.md": [('(v{version})',)],
}


class ReleaseError(Exception):
    pass


def git(*args: str, check: bool = True) -> str:
    result = subprocess.run(
        ["git", *args], cwd=ROOT, text=True, capture_output=True, check=False
    )
    if check and result.returncode:
        raise ReleaseError(result.stderr.strip() or "Git command failed")
    return result.stdout.strip()


def current_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = VERSION_PATTERN.search(text)
    if not match:
        raise ReleaseError("Could not read project version from pyproject.toml")
    return match.group(1)


def working_tree_clean() -> bool:
    return not git("status", "--porcelain")


def require_clean_tree() -> None:
    if not working_tree_clean():
        raise ReleaseError(
            "Commit or stash all changes before preparing or tagging a release."
        )


def next_version(current: str, requested: str) -> str:
    major, minor, patch = (int(part) for part in current.split("."))
    if requested == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if requested == "minor":
        return f"{major}.{minor + 1}.0"
    if requested == "major":
        return f"{major + 1}.0.0"
    if not re.fullmatch(r"\d+\.\d+\.\d+", requested):
        raise ReleaseError("Choose patch, minor, major, or an explicit X.Y.Z version.")
    if tuple(map(int, requested.split("."))) <= tuple(map(int, current.split("."))):
        raise ReleaseError(f"New version {requested} must be greater than {current}.")
    return requested


def release_base(version: str) -> str:
    match = git(
        "log", "-1", "--format=%H", "--grep", f"chore(release): cut v{version}", check=False
    )
    if match:
        return match
    tag = f"v{version}"
    if git("rev-parse", "--verify", f"refs/tags/{tag}", check=False):
        return tag
    raise ReleaseError(f"Could not find the release commit or tag for v{version}.")


def draft_change_lines(version: str) -> list[str]:
    base = release_base(version)
    subjects = git("log", "--reverse", "--format=%s", f"{base}..HEAD").splitlines()
    subjects = [
        subject.strip()
        for subject in subjects
        if subject.strip() and not subject.lower().startswith(("merge ", "chore(release)"))
    ]
    if not subjects:
        return ["- Add the reviewed changes for this release."]
    return [f"- {subject}" for subject in subjects]


def plan_version_updates(old: str, new: str) -> dict[Path, str]:
    planned: dict[Path, str] = {}
    for relative, patterns in VERSION_FILES.items():
        path = ROOT / relative
        text = path.read_text(encoding="utf-8")
        for (template,) in patterns:
            previous = template.format(version=old)
            replacement = template.format(version=new)
            if previous not in text:
                raise ReleaseError(f"Expected version reference not found in {relative}: {previous}")
            text = text.replace(previous, replacement)
        planned[path] = text

    notes_path = ROOT / "RELEASE_NOTES.md"
    notes = notes_path.read_text(encoding="utf-8")
    if not re.search(rf"(?m)^## v{re.escape(old)}$", notes):
        raise ReleaseError(f"RELEASE_NOTES.md has no v{old} section to build from.")
    release_section = (
        f"## v{new}\n\n"
        "**Theme:** Draft release summary. Review this section before tagging.\n\n"
        f"### Changes since v{old}\n\n"
        + "\n".join(draft_change_lines(old))
        + "\n\n"
    )
    anchor = "# Release Notes\n\n"
    if not notes.startswith(anchor):
        raise ReleaseError("RELEASE_NOTES.md has an unexpected header format.")
    planned[notes_path] = notes.replace(anchor, anchor + release_section, 1)
    return planned


def check_release_sync() -> None:
    version = current_version()
    problems = []
    for relative, patterns in VERSION_FILES.items():
        text = (ROOT / relative).read_text(encoding="utf-8")
        for (template,) in patterns:
            expected = template.format(version=version)
            if expected not in text:
                problems.append(f"{relative}: missing {expected}")
    notes = (ROOT / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    if not re.search(rf"(?m)^## v{re.escape(version)}$", notes):
        problems.append(f"RELEASE_NOTES.md: missing ## v{version}")
    if problems:
        raise ReleaseError("Release references are out of sync:\n- " + "\n- ".join(problems))
    print(f"Release references are synchronized at v{version}.")


def release_status() -> None:
    version = current_version()
    print("SOC-Forge release status")
    print(f"Current version: v{version}")

    try:
        check_release_sync()
    except ReleaseError as exc:
        print(f"Version references: OUT OF SYNC ({exc})")

    current_tag = f"v{version}"
    if git("rev-parse", "--verify", f"refs/tags/{current_tag}", check=False):
        print(f"Current version tag: {current_tag} exists locally")
    else:
        print(f"Current version tag: {current_tag} not created")

    release_commit = git(
        "log", "-1", "--format=%h %s", "--grep", f"chore(release): cut v{version}", check=False
    )
    if release_commit:
        print(f"Release commit: {release_commit}")
    else:
        print("Release commit: none found")

    tags = git("tag", "--list", "v[0-9]*", "--sort=-version:refname").splitlines()
    if tags:
        latest_tag = tags[0]
        commits = git("rev-list", "--count", f"{latest_tag}..HEAD")
        print(f"Latest local version tag: {latest_tag}")
        print(f"Commits since that tag: {commits}")
    else:
        print("Latest local version tag: none")

    if working_tree_clean():
        print("Working tree: clean")
    else:
        print("Working tree: has uncommitted changes")


def prepare(requested: str) -> None:
    require_clean_tree()
    old = current_version()
    new = next_version(old, requested)
    if git("rev-parse", "--verify", f"refs/tags/v{new}", check=False):
        raise ReleaseError(f"Tag v{new} already exists.")
    updates = plan_version_updates(old, new)
    for path, contents in updates.items():
        path.write_text(contents, encoding="utf-8")
    check_release_sync()
    print(f"Prepared v{new}; updated {len(updates)} files and drafted release notes.")
    print("Review RELEASE_NOTES.md, run the suite and package checks, then commit the release prep.")
    print("No commit, tag, push, or publication was performed.")


def create_tag() -> None:
    require_clean_tree()
    check_release_sync()
    version = current_version()
    tag = f"v{version}"
    if git("rev-parse", "--verify", f"refs/tags/{tag}", check=False):
        raise ReleaseError(f"Tag {tag} already exists.")
    git("tag", "-a", tag, "-m", f"SOC-Forge {tag}")
    print(f"Created local annotated tag {tag}.")
    print("Push it only after you have reviewed the commit and release notes: git push origin main --tags")


def usage() -> None:
    print(
        "Usage: soc release prepare patch|minor|major|X.Y.Z\n"
        "       soc release status\n"
        "       soc release check\n"
        "       soc release tag"
    )


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help", "help"}:
        usage()
        return 0
    action = argv[0]
    if action == "prepare" and len(argv) == 2:
        prepare(argv[1])
    elif action == "status" and len(argv) == 1:
        release_status()
    elif action == "check" and len(argv) == 1:
        check_release_sync()
    elif action == "tag" and len(argv) == 1:
        create_tag()
    else:
        usage()
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except ReleaseError as exc:
        print(f"Release helper: {exc}", file=sys.stderr)
        raise SystemExit(1)
