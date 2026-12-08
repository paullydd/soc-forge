# Release Notes

## v3.8.0

**Theme:** Faster navigation and more readable investigation workflows in the web workspace and terminal.

### Web investigations

- Added read-only Investigation Replay, Case Relationships, and entity pivots to the Timeline workbench. Timeline filters keep time, attribution, and search controls together, and filtered activity can be exported as CSV.
- Added paging across findings, evidence, hypotheses, decisions, response actions, and handoff results. Case and investigation lists support focused browsing, and workspace search narrows relevant lists.
- Moved routine edits into inline forms for workspace creation, ownership and status, annotations, evidence, reasoning, findings, and response actions. The case header keeps status visible while scrolling.
- Restored the originating view and selection when returning from drilldowns. Loading and error messages now appear where a request was made, and stale responses no longer replace newer selections. Fixed an investigation detail rendering error caused by reassigned panel IDs.

### Web workspace readability

- Case evidence is paged, and secondary context starts collapsed across case detail, Detection, Operations Queue, Security Analysis, and Reporting. Narrow layouts make it easier to move between selected records and their details.
- Security Analysis timeline rows wrap on small screens. Entity results appear beside their search flow, relationship details link directly to participating investigations, and ATT&CK technique projections in Hunts can be cleared.
- The Command Center shows three recent entries by default and keeps additional entries and security context available to expand. System keeps required checks and optional checks that need attention visible.
- Investigation Reports show active findings up front. Reporting Exports lists available artifacts, groups unavailable files in an expandable section, and links to the Investigation-owned Handoff workflow.

### Terminal

- Shared terminal renderers now handle more investigation, detection, reporting, case, alert, and System screens. Alert detail and report selection use consistent rendering and prompts.
- Investigation Replay, the graph overview, and entity relationship views use shared presentation for a more consistent experience across terminal widths.

## v3.7.0

**Theme:** Multi-source telemetry. SOC-Forge now ingests Linux SSH, auditd, and nginx logs alongside Windows events, correlates a web-to-root attack chain across them, and fixes how overlapping correlations become cases.

### Ingestion

- Added three Linux/web adapters, each selected explicitly with `--format` (they have no auto-detected extension): `linux-auth-log` (sshd events, syslog and journald-ISO line shapes), `linux-auditd` (SYSCALL/EXECVE records grouped by audit id and reassembled into a command line, plus file-watch SYSCALL/PATH events), and `nginx-access-log` (combined log format).
- The `linux-auditd` adapter now accumulates repeated `PATH` records for one audit id instead of keeping only the last, which would have dropped data for file-watch events.
- EVTX normalization now extracts `TicketEncryptionType`, so Kerberos detections work against real `.evtx` evidence and not only synthetic JSONL.
- The web "Load Telemetry File" panel can upload all three Linux formats (as `.log`/`.txt`, with the format chosen in the dropdown). A `.log`/`.txt` upload without a log format is refused up front, and an upload that parses to zero events is rejected with the loader's diagnostics and leaves the current workspace untouched rather than replacing it with an empty analysis.

### Detection Engineering

- Added `SOCF-027`: SSH accepted logon from an external-looking source address, mapped to Initial Access (`T1133`). The Linux counterpart of `SOCF-023`.
- Added `SOCF-028`: tar `--checkpoint-action` option injection from auditd execve telemetry, mapped to Privilege Escalation (`T1053.003`) and Execution (`T1059.004`). The Linux counterpart of `SOCF-026`.
- Added `SOCF-029`: web content-discovery burst (many distinct 404 paths from one address in a short window), mapped to Reconnaissance (`T1595.003`). Reconnaissance is mostly undetectable from endpoint telemetry, but this activity appears in the monitored web server's own access log.
- Added `SOCF-030`: successful request to a commonly exposed sensitive path (`.git/`, `.env`, backup and config files), mapped to Credential Access (`T1552.001`).
- Added `SOCF-031`: SSH `authorized_keys` modification, mapped to Persistence (`T1098.004`).
- Added `SOCF-032`: modification of sensitive account and privilege files (passwd, shadow, sudoers, cron paths), mapped to Persistence (`T1098`).
- Added `SOCF-033`: Kerberoasting, detected as an RC4 (`0x17`) service-ticket sweep (event 4769) in which one account requests tickets for several distinct service principal names (SPNs) in a short window, mapped to Credential Access (`T1558.003`).
- Bundled rule count is now 32, covering 12 of 14 Enterprise ATT&CK tactics (Reconnaissance is newly partially covered, and Persistence now has Linux rules).
- Added `SOCF-CORR-015`/`016`/`017`, chaining web content discovery, sensitive-path exposure, SSH access, and Linux privilege escalation into one narrative. All of `SOCF-023`/`024`/`027`/`028`/`029`/`030` now appear in attack-path reconstruction.

### Correlation And Reconstruction Fixes

- Correlations that share a "bridge" alert now merge into one case (a union-find pass in `correlate_alerts`). Previously each later correlation overwrote the earlier case tag, so a chain fragmented into several cases. This also corrected pre-existing fragmentation in the Windows set (`SOCF-CORR-004` and `005` overlap), so the demo scenarios now produce fewer, more complete cases: Attack Chain yields 3 cases instead of 6, and Detection Lab yields 1 instead of 3. Alert counts are unchanged.
- Reconstruction now falls back to `details["ip"]` for an alert's source address, which is where the rule engine actually puts it, so the same-source-address link signal fires on real alerts and not only on test fixtures.
- Attack-path extraction replaces a greedy single-path walk with a longest-path search, so a poorly connected earliest event no longer truncates the path. Events that cannot be connected to the chosen path are now listed under `gaps` instead of vanishing.

## v3.6.2

**Theme:** A new detection rule inspired by a real CTF privilege-escalation technique.

### Detection Engineering

- Added `SOCF-026`: tar/bsdtar `--checkpoint-action` wildcard/option injection, mapped to Privilege Escalation (`T1053.005`, Scheduled Task/Job: Scheduled Task) and Execution (`T1059`, Command and Scripting Interpreter). Windows-telemetry translation of a Linux CTF technique where a privileged backup script's `tar -czf ... *` invocation was tricked, via attacker-controlled filenames in a writable directory, into executing an injected command as root; `tar.exe` (bsdtar) ships with Windows 10/11 by default and is vulnerable to the identical argument-injection mechanism.
- Bundled rule count is now 25, covering the same 11 of 14 Enterprise ATT&CK tactics.

## v3.6.1

**Theme:** Close an Initial Access / Discovery detection gap with two new rules and a fuller Attack Chain demo scenario.

### Detection Engineering

- Added `SOCF-023`: RDP logon from an external-looking source address, mapped to Initial Access (`T1133`, External Remote Services). Heuristic on the address prefix (excludes common private/loopback/link-local ranges); not full IP validation.
- Added `SOCF-024`: account or group discovery command execution (`whoami`, `net user`/`group`/`localgroup`), mapped to Discovery (`T1087`, Account Discovery).
- Added `SOCF-CORR-014`: correlates external initial access with subsequent discovery activity on the same host into one case.
- ATT&CK tactic coverage of the bundled rule set now includes Initial Access and Discovery in addition to the eight tactics already covered.

### Attack Chain Demo Scenario

- Extended the Attack Chain simulator scenario to open with an external RDP logon and discovery commands (`whoami`, `net localgroup administrators`) before the existing persistence, privilege escalation, and defense evasion steps, so the demo now shows a complete kill chain from initial access through impact.
- Regenerated the checked-in `samples/attack_chain_demo/` artifacts and documentation to match (14 alerts, 5 correlated alerts, 6 cases).

### Security Hardening (carried in this release)

- Closed a shell command-injection path in the analyst console, added optional HTTP Basic Auth and security response headers to the web UI, added a request body size cap, switched EVTX record parsing to `defusedxml`, and added `bandit`/`pip-audit` plus pinned GitHub Actions to CI.

## v3.6.0

**Theme:** One coherent, accessible analyst web application across the established SOC-Forge workspaces.

### Shared Web Experience

- Reorganized the local web interface around one grouped application shell and shared dark analyst-console design system.
- Redesigned the Command Center to prioritize authoritative operational attention, recent attributed activity, and bounded supporting security context.
- Added consistent workspace hierarchy, tab behavior, focus treatment, metric presentation, analyst-readable UTC metadata, and desktop-first responsive layouts.

### Investigation, Detection, and Operations

- Consolidated the Investigation Workspace into Summary, Findings, Evidence, Timeline, Response, and Handoff tabs while preserving revisioned durable state and existing mutation boundaries.
- Consolidated alerts, deterministic rules, observed ATT&CK activity, coverage context, and health into one Detection Workspace without claiming complete ATT&CK coverage.
- Redesigned Operations as a read-only list/detail prioritization surface over authoritative Findings and Response Actions; it does not add queue-owned state or SOAR behavior.

### Security Analysis

- Added one Security Analysis Workspace for overview, exact entity exploration, observed ATT&CK activity, deterministic relationships, chronology, and Hunt projections.
- Made authoritative host, user, IP address, and process values discoverable while retaining the existing exact-match exploration semantics and explicit machine/analyst provenance.
- Preserved the boundaries that chronology is not causality and shared observations do not establish attacker or campaign identity.

### Reporting and System

- Added a Reporting Workspace for existing reports, durable Investigation Reports, deterministic executive context, and supported artifacts.
- Kept Reporting distinct from the structured, validated Investigation Handoff owned by Investigations.
- Added a read-only System Workspace for platform status, bounded configuration, asset health, known storage, environment, and release identity.

### State, Safety, and Validation

- OFFLINE remains a valid durable analyst state; unavailable machine context is not converted to zero activity.
- UNKNOWN means a safe read-only check could not determine a fact and is not treated as failure.
- Response Actions remain analyst-controlled workflow records. SOC-Forge does not execute remediation, provide live monitoring, integrate a SIEM, or generate AI conclusions.
- Refreshed current walkthrough and release documentation for the consolidated v3.6 navigation. Historical v3.5 screenshots remain archived; current v3.6 web capture is tracked as a manual documentation follow-up where reliable browser capture is unavailable.
- The release-preparation suite contains 1,449 tests before metadata and documentation updates, including exact packaged web-asset, rule-count, and isolated-wheel validation.

## v3.5.0

**Theme:** Deterministic analyst workspaces for detection engineering, security analysis, operations, reporting, and local platform inspection.

### Detection Engineering

- Added the Detection Overview, Rule Catalog, Rule Explainability, Detection Lab, Detection Coverage, and Detection Gaps terminal workspaces.
- Kept rule inspection deterministic and read-only, with explicit ruleset coverage rather than a global effectiveness percentage.

### Security Analysis

- Added FULL/OFFLINE Threat Activity, Entity Explorer, ATT&CK Activity, Cross-Investigation Analysis, Temporal Analysis, and Hunt Workspace projections.
- Preserved machine/analyst attribution and explicit boundaries between observation, chronology, overlap, causality, and attacker or campaign identity.

### Operations and Reporting

- Added deterministic Operations Queue prioritization, Operational Summary, Top Attention, uncovered-Finding handling, and terminal/web source navigation.
- Rebuilt Reporting around Report Center, Investigation Report, Executive Summary, and Export Center while keeping Investigation Handoff authoritative and separate.

### System and Terminal

- Added read-only Platform Status, Configuration, Rule / Asset Health, Repository & Storage, Environment, and About screens.
- Unified startup and System readiness signals and completed shared screen-clearing, width, no-color, ASCII-fallback, and cross-platform terminal behavior.
- Added a concise GitHub landing page, complete v3.5 visual walkthrough, and indexed versioned screenshot set across terminal and supported web workflows.

### Safety and Validation

- Response Actions remain analyst-controlled workflow records; SOC-Forge does not execute remediation.
- Read-only projections do not persist derived state or auto-load analysis snapshots.
- The release-candidate suite contains 1,412 tests, including isolated wheel installation and packaged rule/static-asset validation.

## v3.0.0

**Theme:** Durable, evidence-grounded investigation from deterministic analysis through validated handoff.

### Durable Investigation Workspaces

- Persistent local investigations with revision-aware ownership, status, annotations, and decisions.
- Consistent workspace workflows across the analyst console and local web UI.

### Evidence-Centered Investigation

- Stable evidence identities with field-level provenance and bounded sensitive-value handling.
- Analyst selection of supporting, contradicting, and contextual evidence without mutating completed analysis.

### Hypotheses and Decisions

- Analyst-authored hypotheses with controlled assessment, reopening, evidence relationships, and append-only decision history.
- Controlled investigation decisions remain distinct from machine-generated detections and cases.

### Timeline and Pivot Workbench

- Canonical investigation timelines, deterministic filtering, normalized entities, and explainable pivots.
- Evidence and reasoning overlays in read-only console and web workflows.
- Opaque web entity identifiers scoped to an investigation and its matching analysis.

### Investigation Handoff

- Deterministic directory bundles containing bounded investigation, evidence, hypothesis, decision, annotation, timeline, and source-artifact content.
- Artifact allowlisting, SHA-256 inventory, offline validation, tamper detection, and console/web parity.
- Handoff IDs identify an investigation revision and selected investigation identities; they are not a cryptographic content address for every bundle byte.

### Known Limitations

SOC-Forge remains a local, analyst-operated platform. It has no authentication, hosted multi-user support, live collection, automated response, automatic redaction, cryptographic signing, archive packaging, or cloud sharing. Local repository access is not protected by cross-process locking. Live desktop-browser automation remains limited. Process-basename pivots can intentionally broaden matches. Generated artifacts and handoffs may contain sensitive telemetry and analyst-authored content and must be reviewed before sharing.

## v2.3.0

**Theme:** Expanded endpoint detection coverage across collection, defense evasion, and impact.

### Highlights

- Added SOCF-020 archive staging coverage for collection behavior.
- Added SOCF-021 detection for Windows security-control tampering.
- Added SOCF-022 detection for recovery and shadow-copy deletion.
- Added native Windows Security Event ID 4688 paths and provider-qualified Sysmon Event ID 1 paths for the endpoint process rules.
- Corrected attack-step ownership for service execution, Collection, Defense Evasion, and Impact.
- Added reconstruction coverage for SOCF-020, SOCF-021, and SOCF-022.
- Included all 21 built-in YAML rules in wheel and source distributions.
- Added clean-installed-wheel validation that discovers built-in rules outside the source checkout and triggers SOCF-021.

### Detection Limits

These detections provide explainable investigation signals, not malware certainty or prevention. Legitimate administration, backup maintenance, and disaster-recovery testing may produce alerts. Alternate command syntax or tooling may bypass string-based matching. Command-line evidence can contain sensitive arguments and should be reviewed or redacted before sharing generated artifacts. Sysmon Event ID 1 support requires the `Microsoft-Windows-Sysmon` provider and does not imply complete Sysmon compatibility or live response capability.
