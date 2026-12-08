# SOC-Forge Developer and Defensive Lab Commands

The `scripts/soc` helper uses the repository's `.venv` when present, then falls
back to `python3`. Setup is explicit: it creates `.venv` and installs the
project's runtime and developer dependencies. It does not alter your shell
setup.

From the repository root, create the development environment and check it:

```bash
./scripts/soc setup
./scripts/soc doctor
```

`setup` is safe to rerun. It installs the editable project with the `dev` extra
(`pytest`, `build`, and `twine`) into `.venv`. Then use the workflow commands:

```bash
./scripts/soc help
./scripts/soc web
./scripts/soc analyze samples/linux/auth.log --format linux-auth-log
./scripts/soc demo attack_chain
./scripts/soc test
./scripts/soc check
./scripts/soc coverage
./scripts/soc quality
./scripts/soc build
```

`doctor` reports the selected interpreter, virtual environment, imports,
developer tools, Git state, and optional Nmap/tshark availability. It exits
with an error when required development setup is missing. Nmap and tshark are
optional unless you use the corresponding lab helpers.

To use the shorter `soc` command in Bash or Zsh, source the helper from the
repository:

```bash
source scripts/soc-env.sh
soc help
```

To load it automatically in future Zsh sessions, add this line to `~/.zshrc`
and open a new terminal:

```bash
source ~/Cyber/Projects/soc-forge/scripts/soc-env.sh
```

## Developer Dashboard

Run `soc dashboard` for a local snapshot of your branch, staged and unstaged
changes, untracked files, and commits since the latest reachable release tag.
The Git comparison uses upstream information already available locally.

The dashboard keeps the latest full-suite and focused runs separately. A
result matches the checkout when its starting commit, staged changes, unstaged
changes, and non-ignored untracked file contents still match. Older results
without a snapshot are unverified unless their commit already differs. Runs
with extra pytest arguments are recorded as focused selections. The dashboard
keeps the latest full-suite attempt and the last pass. If a rerun is interrupted,
preflight uses the last completed result and still requires a matching checkout.
A completed failure remains blocking.

Run `soc dashboard --ci` to look up the GitHub CI run for the exact local HEAD
and the release workflow for the latest reachable version tag. This lookup
uses `gh`, the GitHub.com `origin` remote, network access, and existing GitHub
CLI authentication. The plain dashboard stays local.

Run `soc dashboard --watch` in a split terminal pane for a local view that
refreshes every two seconds. On macOS and Linux it shows active `soc test` runs
and elapsed time alongside completed results. Use Ctrl-C to close the view.
Run `soc dashboard --ci` separately when you want a GitHub snapshot.

```bash
soc dashboard
soc test tests/test_web_app.py
soc dashboard
```

In an interactive terminal, `soc test` shows the branch, starting commit, and
test selection in the SOC-Forge Verification panel. Compact progress streams
color-coded outcome markers and shows completed and collected counts. It uses
ASCII markers on terminals with limited character support. Failures still
include their pytest tracebacks. The final panel shows the result, wall-clock
duration, and exit code, plus outcome totals for interactive compact runs.

Use `soc test --compact` to select the same progress format in redirected logs,
or `soc test --rich` for the Rich reporter. Redirected `soc test` output keeps
the standard concise pytest format by default.

Use `soc test --failed` after a failed run to rerun pytest's cached failures.
Combine it with either reporter, for example `soc test --compact --failed`.
Reruns are recorded as focused results. If the cache has no failures, or none
match the selection, the command exits successfully without running tests or
replacing a recorded result.

Each worktree keeps its own last-test result in Git metadata. Use the existing
Git commands to review, commit, and push when ready.

## Push Preflight

After committing the changes you intend to push, run the full suite and check
local readiness:

```bash
soc test --compact
soc preflight
```

Preflight checks Python syntax, whitespace, release version references, the
worktree, and your locally known upstream. It also requires a passing full-suite
result that matches the checkout. It exits with status 1 and prints the next
action when a check needs attention. It uses local Git refs and does not contact
GitHub.

## Defensive Lab Helpers

`soc scan` accepts only private, loopback, or link-local IP addresses and CIDR
ranges. It runs a TCP connect scan with service detection on the top 100 ports
and saves Nmap output under `out/scans/` (already ignored by Git). Use it only
against systems you own or are authorized to assess.

```bash
soc scan 192.168.128.3
soc scan 192.168.128.0/24
```

`soc pcap` reads a capture and prints its protocol hierarchy with `tshark`:

```bash
soc pcap captures/lab.pcap
```

Both tools require the matching system utility (`nmap` or `tshark`) to be
installed. SOC-Forge's own ingestion and analysis commands do not require them.

## Release Workflow

Start with a clean working tree and commit the feature work. Prepare the next
patch, minor, or major version:

```bash
soc release prepare patch
soc release prepare minor
soc release prepare major
soc release status
```

`soc release status` is a read-only snapshot of the current package version,
version-reference synchronization, local version tags, commits since the latest
tag, and working-tree state. It does not fetch from the remote, so fetch first
if you also need to compare against newly published remote tags.

You can also pass an explicit higher version, such as `soc release prepare 3.8.0`.
The helper updates the version references in package metadata, runtime metadata,
web UI, CI, release tests, README, and current-facing docs. It adds a draft
`RELEASE_NOTES.md` section based on commit subjects since the latest release
commit. Review that text before publishing.

Then run the checks and build the package:

```bash
soc test
soc check
soc build
soc release check
```

Commit the reviewed release prep. Once ready, create a local annotated tag and
push it deliberately:

```bash
soc release tag
git push origin main --tags
```

`release prepare` does not run tests, commit, tag, push, or publish. `release
tag` requires synchronized version references and a clean tree. Nothing is
uploaded until you push the tag. Pushing `vX.Y.Z` starts the release workflow,
which checks the version and notes, runs the test suite, builds and validates
the distributions, and creates a **draft GitHub Release** with the notes and
artifacts attached. Review the draft in GitHub and publish it there. If the
workflow is rerun for an existing draft, it refreshes the notes and assets; it
refuses to change an already published release.
