from __future__ import annotations

import argparse
import base64
from email.parser import BytesParser
from email.policy import default as email_policy
import hmac
import json
import mimetypes
import ipaddress
import os
import tempfile
import uuid
from collections import Counter
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, unquote, urlparse

from soc_forge.investigations.bootstrap import (
    InvestigationBootstrapAdapter,
    InvestigationBootstrapError,
)
from soc_forge.investigations.evidence_catalog import (
    AmbiguousLegacyEvidenceIdentityError,
    EvidenceCandidateNotFoundError,
    UnsupportedEvidenceTypeError,
)
from soc_forge.investigations.evidence_service import (
    DuplicateEvidenceSelectionError,
    EvidenceOutsideScopeError,
    EvidenceSelectionNotFoundError,
    InvalidEvidenceClassificationError,
    InvalidEvidenceRationaleError,
)
from soc_forge.investigations.finding_service import (
    DuplicateFindingError,
    FindingLifecycleError,
    FindingNotFoundError,
    InvalidFindingReferenceError,
    SupersededFindingReadOnlyError,
)
from soc_forge.investigations.handoff import (
    HandoffBundleValidationError,
    HandoffProvenanceMismatchError,
    InvestigationChangedDuringHandoffError,
    RequiredHandoffArtifactMissingError,
    UnsafeHandoffArtifactPathError,
    UnsafeHandoffOutputPathError,
)
from soc_forge.investigations.models import MissingInvestigationReferenceError
from soc_forge.investigations.query_models import (
    AnalysisProvenanceMismatchError,
    InvalidEntityValueError,
    InvestigationEntityIdentityCollisionError,
    InvestigationEntityNotFoundError,
    InvalidTimelineRangeError,
    QuerySourceReferenceNotFoundError,
    UnsupportedEntityTypeError,
    UnsupportedTimelineFilterError,
)
from soc_forge.investigations.paths import resolve_workspace_root
from soc_forge.investigations.reasoning_service import (
    AssessedHypothesisNotEditableError,
    DuplicateHypothesisError,
    DuplicateHypothesisEvidenceError,
    DuplicateReasoningDecisionError,
    HypothesisEvidenceNotFoundError,
    HypothesisEvidenceRelationshipNotFoundError,
    HypothesisNotFoundError,
    InvalidAssessmentRationaleError,
    InvalidDecisionRationaleError,
    InvalidDecisionTypeError,
    InvalidEvidenceClassificationError as InvalidReasoningEvidenceClassificationError,
    InvalidHypothesisStateError,
    InvalidHypothesisStatementError,
    InvalidHypothesisTransitionError,
    InvalidReasoningAuthorError,
    ReasoningReferenceError,
)
from soc_forge.investigations.response_action_service import (
    DuplicateResponseActionError,
    InvalidResponseActionFindingError,
    InvalidResponseActionTransitionError,
    ResponseActionNotFoundError,
    TerminalResponseActionError,
)
from soc_forge.investigations.repository import (
    CorruptInvestigationRecordError,
    InvestigationAlreadyExistsError,
    InvestigationConflictError,
    InvestigationNotFoundError,
    InvestigationRepository,
    InvestigationRepositoryError,
)
from soc_forge.investigations.snapshots import (
    CompletedAnalysisSnapshotStore,
    InvalidSnapshotIdError,
    SnapshotIntegrityError,
    SnapshotNotFoundError,
    SnapshotProvenanceMismatchError,
    SnapshotValidationError,
    UnsupportedSnapshotSchemaError,
)
from soc_forge.investigations.workspace_service import (
    InvalidStatusTransitionError,
    InvestigationWorkspaceError,
    InvestigationWorkspaceService,
)
from soc_forge.core.investigation_graph import build_investigation_graph, summarize_graph
from soc_forge.attack_activity import AttackActivityService
from soc_forge.cross_investigation import CrossInvestigationAnalysisService
from soc_forge.entity_explorer import EntityExplorerService, EntityObservationService
from soc_forge.hunt_workspace import HuntWorkspaceService
from soc_forge.temporal_analysis import TemporalAnalysisService
from soc_forge.threat_activity import ThreatActivityOverviewService
from soc_forge.reporting import (
    ExecutiveSummaryService, InvestigationReportService, ReportCenterService,
)
from soc_forge.system_workspace import SystemWorkspaceService
from soc_forge.investigations.operational_summary import OperationalSummaryService
from soc_forge.investigations.operations_prioritization import OperationsPrioritizationService
from soc_forge.investigations.operations_queue import OperationsQueueService
from soc_forge.detection_engineering import DetectionEngineeringService
from soc_forge.pipeline import (
    LINUX_AUDITD_FORMAT,
    LINUX_AUTH_LOG_FORMAT,
    NGINX_ACCESS_LOG_FORMAT,
    AnalysisOptions,
    InputLoadError,
    load_events_with_diagnostics,
    run_analysis,
    run_analysis_for_events,
)
from soc_forge.rules import BUILTIN_RULES_PATH
from soc_forge.rules.engine import load_rules
from soc_forge.rules.quality import evaluate_rule_quality_from_paths
from soc_forge.simulator import generate_scenario, write_events_jsonl
from soc_forge.web.investigation_api import (
    EvidenceAnalysisProvenanceMismatchError,
    EvidenceAnalysisUnavailableError,
    DecisionNotFoundError,
    HandoffRevisionConflictError,
    InvalidHandoffRequestError,
    InvestigationRequestError,
    LegacyDecisionMutationError,
    TimelineEntryNotFoundError,
    InvestigationWebApplication,
    NoActiveAnalysisError,
)

DEFAULT_OUT_DIR = Path("out")
STATIC_DIR = Path(__file__).with_name("static")
WEB_SCENARIOS = {
    "attack_chain": "Attack Chain",
    "detection_lab": "Detection Lab",
}
INVESTIGATIONS_API_PREFIX = "/api/investigations"

class ScenarioWorkspace(dict):

    def __init__(self, workspace: Dict[str, Any], analysis_result: Any):
        super().__init__(workspace)
        self.analysis_result = analysis_result


def read_json_file(path: Path, default: Any) -> Any:
    if not path.exists():
        return default

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return default


def severity_rank(severity: Any) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(str(severity or "").lower(), 0)


def case_risk(case: Dict[str, Any]) -> int:
    try:
        return int(case.get("risk_score") or case.get("risk") or 0)
    except (TypeError, ValueError):
        return 0


def case_quality_score(case: Dict[str, Any]) -> int:
    quality = case.get("case_quality") if isinstance(case.get("case_quality"), dict) else {}
    try:
        return int(quality.get("quality_score") or 0)
    except (TypeError, ValueError):
        return 0


def collect_rule_counts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts: Dict[str, Dict[str, Any]] = {}
    for alert in alerts:
        rule_id = str(alert.get("rule_id") or "UNKNOWN")
        item = counts.setdefault(rule_id, {"rule_id": rule_id, "count": 0, "title": alert.get("title", "")})
        item["count"] += 1
    return sorted(counts.values(), key=lambda item: (-item["count"], item["rule_id"]))


def collect_tactic_counts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for alert in alerts:
        for mapping in alert.get("mitre", []) or []:
            if not isinstance(mapping, dict):
                continue
            tactic = str(mapping.get("tactic") or "").strip()
            if tactic:
                counts[tactic] = counts.get(tactic, 0) + 1
    return [{"tactic": tactic, "count": count} for tactic, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def _score_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _category_score(name: str, score: int, detail: str) -> Dict[str, Any]:
    bounded = max(0, min(100, int(round(score))))
    return {"name": name, "score": bounded, "grade": _score_grade(bounded), "detail": detail}


def build_detection_scorecard(
    alerts: List[Dict[str, Any]],
    cases: List[Dict[str, Any]],
    hunts: List[Dict[str, Any]],
    out_dir: Path = DEFAULT_OUT_DIR,
    rule_paths: List[str] | None = None,
) -> Dict[str, Any]:
    paths = rule_paths or [str(BUILTIN_RULES_PATH)]
    rules = load_rules(paths)
    enabled_rules = [rule for rule in rules if rule.enabled]
    quality = evaluate_rule_quality_from_paths(paths)

    mapped_rules = [rule for rule in enabled_rules if rule.mitre]
    techniques = sorted({str(mapping.get("id") or mapping.get("technique_id") or "") for rule in enabled_rules for mapping in rule.mitre if mapping})
    tactics = sorted({str(mapping.get("tactic") or "") for rule in enabled_rules for mapping in rule.mitre if str(mapping.get("tactic") or "").strip()})
    severities = Counter(rule.severity for rule in enabled_rules)
    correlation_alerts = [alert for alert in alerts if str(alert.get("rule_id") or "").startswith("SOCF-CORR")]
    context_rules = []
    for rule in enabled_rules:
        details = rule.emit.get("details") if isinstance(rule.emit, dict) else {}
        if not isinstance(details, dict):
            continue
        has_message = "message" in details
        has_context = any(field in details for field in {"host", "ip", "src_ip", "username", "actor", "target_user", "group", "group_name", "service_name", "task_name"})
        if has_message and has_context:
            context_rules.append(rule)

    metadata_score = 100 if quality.passed else max(0, 100 - len(quality.warnings) * 5 - len(quality.errors) * 20)
    mitre_score = 100 if not enabled_rules else len(mapped_rules) * 100 / len(enabled_rules)
    context_score = 100 if not enabled_rules else len(context_rules) * 100 / len(enabled_rules)
    correlation_score = min(100, len(correlation_alerts) * 25 + len([rule for rule in enabled_rules if "corr" in rule.id.lower()]) * 10)
    demo_score = 0
    demo_score += 30 if alerts else 0
    demo_score += 25 if cases else 0
    demo_score += 15 if hunts else 0
    demo_score += 15 if correlation_alerts else 0
    demo_score += 15 if (out_dir / "report.html").exists() else 0
    rule_depth_score = min(100, len(enabled_rules) * 5)

    categories = [
        _category_score("Rule Quality", metadata_score, f"{len(quality.errors)} errors, {len(quality.warnings)} warnings"),
        _category_score("MITRE Coverage", mitre_score, f"{len(tactics)} tactics, {len([t for t in techniques if t])} techniques"),
        _category_score("Evidence Context", context_score, f"{len(context_rules)} of {len(enabled_rules)} enabled rules emit analyst context"),
        _category_score("Correlation Depth", correlation_score, f"{len(correlation_alerts)} correlation alerts in current workspace"),
        _category_score("Demo Readiness", demo_score, f"{len(alerts)} alerts, {len(cases)} cases, {len(hunts)} hunts"),
        _category_score("Rule Inventory", rule_depth_score, f"{len(enabled_rules)} enabled rules"),
    ]
    overall = round(sum(item["score"] for item in categories) / len(categories)) if categories else 0

    return {
        "overall_score": overall,
        "grade": _score_grade(overall),
        "rule_count": len(rules),
        "enabled_rule_count": len(enabled_rules),
        "quality_gate": quality.passed,
        "finding_counts": {"errors": len(quality.errors), "warnings": len(quality.warnings)},
        "categories": categories,
        "coverage": {
            "tactic_count": len(tactics),
            "technique_count": len([t for t in techniques if t]),
            "tactics": tactics,
        },
        "severity_balance": [{"severity": severity, "count": count} for severity, count in sorted(severities.items())],
        "correlation_alert_count": len(correlation_alerts),
        "demo_signal_count": len(alerts) + len(cases) + len(hunts) + len(correlation_alerts),
    }


def attach_web_graphs(cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []
    for case in cases:
        if not isinstance(case, dict):
            continue
        copy = dict(case)
        graph = build_investigation_graph(copy)
        copy["web_graph"] = {
            "nodes": graph.get("nodes", {}),
            "edges": graph.get("edges", []),
            "primary_path": graph.get("primary_path", []),
            "summary": summarize_graph(graph),
            "timeline_count": graph.get("timeline_count", 0),
            "alert_count": graph.get("alert_count", 0),
        }
        enriched.append(copy)
    return enriched


def load_workspace(out_dir: Path = DEFAULT_OUT_DIR) -> Dict[str, Any]:
    cases = read_json_file(out_dir / "cases.json", [])
    alerts = read_json_file(out_dir / "alerts.json", [])
    hunts = read_json_file(out_dir / "hunts.json", [])
    reconstructions = read_json_file(out_dir / "reconstructions.json", [])

    if not isinstance(cases, list):
        cases = []
    if not isinstance(alerts, list):
        alerts = []
    if not isinstance(hunts, list):
        hunts = []
    if not isinstance(reconstructions, list):
        reconstructions = []

    cases = attach_web_graphs(cases)
    cases = sorted(cases, key=lambda case: (-case_risk(case), str(case.get("case_id") or "")))
    alerts = sorted(alerts, key=lambda alert: (severity_rank(alert.get("severity")), str(alert.get("timestamp") or "")), reverse=True)

    return {
        "summary": build_summary(cases, alerts, hunts, reconstructions, out_dir),
        "detection_scorecard": build_detection_scorecard(alerts, cases, hunts, out_dir),
        "detection_rules": build_detection_rule_catalog(),
        "cases": cases,
        "alerts": alerts,
        "hunts": hunts,
        "reconstructions": reconstructions,
    }


def build_detection_rule_catalog() -> List[Dict[str, Any]]:
    """Project the existing read-only rule catalog for web presentation."""
    return [
        {
            "rule_id": entry.rule_id,
            "title": entry.title,
            "enabled": entry.enabled,
            "severity": entry.severity,
            "score": entry.score,
            "description": entry.description,
            "tags": list(entry.tags),
            "author": entry.author,
            "created": entry.created,
            "logsource": entry.logsource,
            "attack_mappings": [
                {
                    "tactic": mapping.tactic,
                    "technique": mapping.technique,
                    "technique_id": mapping.technique_id,
                }
                for mapping in entry.attack_mappings
            ],
            "match_metadata": entry.match_metadata,
            "emit_metadata": entry.emit_metadata,
            "aggregate_metadata": entry.aggregate_metadata,
            "score_modifiers_metadata": entry.score_modifiers_metadata,
        }
        for entry in DetectionEngineeringService().rule_catalog()
    ]


def build_summary(
    cases: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    hunts: List[Dict[str, Any]],
    reconstructions: List[Dict[str, Any]],
    out_dir: Path = DEFAULT_OUT_DIR,
) -> Dict[str, Any]:
    correlated_alerts = [alert for alert in alerts if str(alert.get("rule_id") or "").startswith("SOCF-CORR")]
    top_case = max(cases, key=case_risk) if cases else None
    quality_scores = [case_quality_score(case) for case in cases if case_quality_score(case) > 0]

    return {
        "case_count": len(cases),
        "alert_count": len(alerts),
        "correlated_alert_count": len(correlated_alerts),
        "hunt_count": len(hunts),
        "reconstruction_count": len(reconstructions),
        "top_case_id": top_case.get("case_id") if top_case else None,
        "top_case_title": top_case.get("title") if top_case else None,
        "top_case_risk": case_risk(top_case) if top_case else 0,
        "average_case_quality": round(sum(quality_scores) / len(quality_scores), 1) if quality_scores else 0,
        "rule_counts": collect_rule_counts(alerts)[:8],
        "tactic_counts": collect_tactic_counts(alerts)[:8],
        "artifacts": {
            "report_html": (out_dir / "report.html").exists(),
            "cases_json": (out_dir / "cases.json").exists(),
            "alerts_json": (out_dir / "alerts.json").exists(),
        },
    }


def safe_artifact_path(out_dir: Path, requested: str) -> Path | None:
    allowed = {
        "report.html": out_dir / "report.html",
        "detection_lab_report.html": out_dir / "detection_lab_report.html",
        "cases.json": out_dir / "cases.json",
        "alerts.json": out_dir / "alerts.json",
        "hunts.json": out_dir / "hunts.json",
        "reconstructions.json": out_dir / "reconstructions.json",
    }
    return allowed.get(requested)


def run_demo_scenario(scenario: str, out_dir: Path = DEFAULT_OUT_DIR) -> Dict[str, Any]:
    if scenario not in WEB_SCENARIOS:
        raise ValueError(f"Unsupported scenario: {scenario}")

    out_dir.mkdir(parents=True, exist_ok=True)
    events = generate_scenario(scenario)
    events_path = write_events_jsonl(events, out_dir / f"{scenario}_events.jsonl")
    result = run_analysis_for_events(
        AnalysisOptions(
            events=events,
            input_name=events_path.name,
            output_dir=out_dir,
            events_path=events_path,
        )
    )

    workspace = load_workspace(out_dir)
    workspace["active_scenario"] = scenario
    workspace["scenario_label"] = WEB_SCENARIOS[scenario]
    workspace["generated_event_count"] = result.event_count
    return ScenarioWorkspace(workspace, result)


UPLOAD_TEXT_LOG_SUFFIXES = {".log", ".txt"}
UPLOAD_TEXT_LOG_FORMATS = {
    LINUX_AUTH_LOG_FORMAT,
    LINUX_AUDITD_FORMAT,
    NGINX_ACCESS_LOG_FORMAT,
}
UPLOAD_ALLOWED_SUFFIXES = {".jsonl", ".csv", ".evtx"} | UPLOAD_TEXT_LOG_SUFFIXES
UPLOAD_FORMAT_OVERRIDES = {
    "jsonl",
    "windows-security-csv",
    "windows-security-evtx",
    "evtx",
} | UPLOAD_TEXT_LOG_FORMATS
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_BUNDLE_FILES = 10


class IngestUploadError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        diagnostics: List[Dict[str, Any]] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.diagnostics = diagnostics or []


def parse_ingest_bundle(body: bytes, content_type: str) -> List[Dict[str, Any]]:
    """Parse a bounded browser multipart bundle and its per-file formats."""
    envelope = (
        b"MIME-Version: 1.0\r\nContent-Type: "
        + content_type.encode("ascii", errors="ignore")
        + b"\r\n\r\n"
        + body
    )
    message = BytesParser(policy=email_policy).parsebytes(envelope)
    if not message.is_multipart():
        raise IngestUploadError("Upload must use multipart form data.")

    formats: List[str | None] | None = None
    files: Dict[int, Dict[str, Any]] = {}
    for part in message.iter_parts():
        if part.get_content_disposition() != "form-data":
            continue
        field_name = part.get_param("name", header="content-disposition") or ""
        if field_name == "formats":
            try:
                raw_formats = json.loads(part.get_content())
            except (json.JSONDecodeError, TypeError) as exc:
                raise IngestUploadError("File format metadata is invalid.") from exc
            if not isinstance(raw_formats, list):
                raise IngestUploadError("File format metadata must be a list.")
            formats = [str(item) if item else None for item in raw_formats]
            continue

        if not field_name.startswith("file_"):
            continue
        try:
            index = int(field_name.removeprefix("file_"))
        except ValueError as exc:
            raise IngestUploadError("Bundle file field is invalid.") from exc
        raw_filename = part.get_filename()
        if raw_filename is None or index < 0 or index >= MAX_BUNDLE_FILES or index in files:
            raise IngestUploadError("Bundle contains an invalid or duplicate file entry.")
        filename = sanitize_upload_filename(raw_filename)
        files[index] = {
            "filename": filename,
            "content": part.get_payload(decode=True) or b"",
        }

    if not files or formats is None or len(files) != len(formats):
        raise IngestUploadError("Bundle must include files and matching format selections.")
    if sorted(files) != list(range(len(files))):
        raise IngestUploadError("Bundle file indexes must be consecutive.")

    bundle = []
    for index in range(len(files)):
        item = files[index]
        input_format = formats[index]
        if input_format is not None and input_format not in UPLOAD_FORMAT_OVERRIDES:
            raise IngestUploadError(f"Unsupported format for '{item['filename']}'.")
        if (
            Path(item["filename"]).suffix.lower() in UPLOAD_TEXT_LOG_SUFFIXES
            and input_format not in UPLOAD_TEXT_LOG_FORMATS
        ):
            raise IngestUploadError(
                f"Choose a log format for '{item['filename']}': Linux SSH auth log, Linux auditd, or nginx access log."
            )
        item["input_format"] = input_format
        bundle.append(item)
    return bundle


def analyze_ingest_bundle(
    files: List[Dict[str, Any]],
    out_dir: Path,
    *,
    preview: bool,
) -> Dict[str, Any] | ScenarioWorkspace:
    """Combine normalized events from multiple sources into one pipeline run."""
    with tempfile.TemporaryDirectory(prefix="soc-forge-ingest-bundle-") as temp_dir:
        temp_root = Path(temp_dir)
        events: List[Dict[str, Any]] = []
        diagnostics: List[Dict[str, Any]] = []
        file_summaries: List[Dict[str, Any]] = []

        for index, item in enumerate(files):
            filename = item["filename"]
            input_path = temp_root / f"{index:02d}-{filename}"
            input_path.write_bytes(item["content"])
            try:
                file_events, file_diagnostics = load_events_with_diagnostics(
                    input_path,
                    input_format=item.get("input_format"),
                )
            except InputLoadError as exc:
                diagnostics.extend({**diagnostic, "source_file": filename} for diagnostic in exc.diagnostics)
                raise IngestUploadError(
                    f"Could not parse '{filename}': {exc}", status=422, diagnostics=diagnostics
                ) from exc
            if not file_events:
                diagnostics.extend({**diagnostic, "source_file": filename} for diagnostic in file_diagnostics)
                raise IngestUploadError(
                    f"No events were loaded from '{filename}'. Check its selected format.",
                    status=422,
                    diagnostics=diagnostics,
                )
            diagnostics.extend({**diagnostic, "source_file": filename} for diagnostic in file_diagnostics)
            events.extend(
                {
                    **event,
                    "source_file": filename,
                    "source_format": item.get("input_format") or "auto-detect",
                }
                for event in file_events
            )
            file_summaries.append({"filename": filename, "event_count": len(file_events)})

        result = run_analysis_for_events(
            AnalysisOptions(
                events=events,
                input_name="Multi-file telemetry bundle",
                case_input_name="Multi-file telemetry bundle",
                output_dir=(temp_root / "analysis") if preview else out_dir,
                write_outputs=not preview,
                write_report=not preview,
                ingest_diagnostics=diagnostics,
            )
        )
        if preview:
            severities = Counter(
                str(alert.get("severity") or "unknown").lower()
                for alert in result.alerts
            )
            return {
                "filename": f"{len(files)} files",
                "files": file_summaries,
                "event_count": result.event_count,
                "alert_count": len(result.alerts),
                "case_count": len(result.cases),
                "rule_count": result.rule_count,
                "alerts_by_severity": dict(sorted(severities.items())),
                "diagnostics": result.ingest_diagnostics,
            }

        bundle_id = uuid.uuid4().hex
        bundle_dir = out_dir / "uploads" / "bundles" / bundle_id
        bundle_dir.mkdir(parents=True, exist_ok=False)
        for index, item in enumerate(files):
            stored_name = f"{index:02d}-{item['filename']}"
            (bundle_dir / stored_name).write_bytes(item["content"])
            file_summaries[index]["stored_path"] = str(
                Path("uploads") / "bundles" / bundle_id / stored_name
            )

        workspace = load_workspace(out_dir)
        workspace["active_scenario"] = None
        workspace["scenario_label"] = f"{len(files)} uploaded files"
        workspace["generated_event_count"] = result.event_count
        workspace["ingested_files"] = file_summaries
        return ScenarioWorkspace(workspace, result)


def sanitize_upload_filename(raw_filename: str) -> str:
    filename = Path(raw_filename).name
    if not filename or "\\" in filename or ".." in filename:
        raise IngestUploadError("A valid filename is required.")
    suffix = Path(filename).suffix.lower()
    if suffix not in UPLOAD_ALLOWED_SUFFIXES:
        raise IngestUploadError(
            f"Unsupported file type '{suffix or filename}'. "
            "Use .jsonl, .csv, .evtx, .log, or .txt (rename rotated logs such as auth.log.1)."
        )
    return filename


def run_ingest_upload(
    file_bytes: bytes,
    filename: str,
    out_dir: Path,
    input_format: str | None = None,
) -> Dict[str, Any]:
    uploads_dir = out_dir / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    saved_path = uploads_dir / filename
    saved_path.write_bytes(file_bytes)

    try:
        result = run_analysis(
            AnalysisOptions(
                input_path=saved_path,
                input_name=filename,
                input_format=input_format,
                output_dir=out_dir,
                require_events=True,
            )
        )
    except InputLoadError as exc:
        raise IngestUploadError(str(exc), status=422, diagnostics=exc.diagnostics) from exc
    except ValueError as exc:
        raise IngestUploadError(str(exc), status=400) from exc

    workspace = load_workspace(out_dir)
    workspace["active_scenario"] = None
    workspace["scenario_label"] = filename
    workspace["generated_event_count"] = result.event_count
    return ScenarioWorkspace(workspace, result)


def run_ingest_preview(
    file_bytes: bytes,
    filename: str,
    input_format: str | None = None,
) -> Dict[str, Any]:
    """Analyze an upload in a disposable directory without changing the workspace."""
    with tempfile.TemporaryDirectory(prefix="soc-forge-ingest-preview-") as temp_dir:
        preview_dir = Path(temp_dir)
        input_path = preview_dir / filename
        input_path.write_bytes(file_bytes)
        try:
            result = run_analysis(
                AnalysisOptions(
                    input_path=input_path,
                    input_name=filename,
                    input_format=input_format,
                    output_dir=preview_dir / "analysis",
                    write_outputs=False,
                    write_report=False,
                    require_events=True,
                )
            )
        except InputLoadError as exc:
            raise IngestUploadError(str(exc), status=422, diagnostics=exc.diagnostics) from exc
        except ValueError as exc:
            raise IngestUploadError(str(exc), status=400) from exc

        severities = Counter(
            str(alert.get("severity") or "unknown").lower()
            for alert in result.alerts
        )
        return {
            "filename": filename,
            "event_count": result.event_count,
            "alert_count": len(result.alerts),
            "case_count": len(result.cases),
            "rule_count": result.rule_count,
            "alerts_by_severity": dict(sorted(severities.items())),
            "diagnostics": result.ingest_diagnostics,
        }


MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024


class SocForgeWebHandler(BaseHTTPRequestHandler):
    out_dir = DEFAULT_OUT_DIR
    auth_token: str | None = None

    def log_message(self, format: str, *args: Any) -> None:
        return

    def is_authorized(self) -> bool:
        if not self.auth_token:
            return True
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[len("Basic "):]).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        _, _, password = decoded.partition(":")
        return hmac.compare_digest(password, self.auth_token)

    def require_auth(self) -> bool:
        if self.is_authorized():
            return True
        body = b"Authentication required"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="SOC-Forge"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(body)
        return False

    def send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )

    def send_json(
        self,
        payload: Any,
        status: int = 200,
        *,
        no_store: bool = False,
    ) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json_error(self, message: str, status: int) -> None:
        self.send_json({"error": message}, status=status)


    def send_investigation_error(
        self,
        code: str,
        message: str,
        status: int,
        *,
        investigation_id: str | None = None,
        latest: Dict[str, Any] | None = None,
    ) -> None:
        error: Dict[str, Any] = {"code": code, "message": message}
        if investigation_id:
            error["investigation_id"] = investigation_id
        payload: Dict[str, Any] = {"error": error}
        if latest is not None:
            payload["latest"] = latest
        self.send_json(payload, status=status, no_store=True)

    def send_revision_conflict(
        self,
        investigation_id: str | None,
    ) -> None:
        error: Dict[str, Any] = {
            "code": "revision_conflict",
            "message": "The investigation changed in another session.",
        }
        if investigation_id:
            error["investigation_id"] = investigation_id
            try:
                current = self.investigation_app.get_investigation(investigation_id)
                error["current_revision"] = current["revision"]
            except InvestigationRepositoryError:
                pass
        self.send_json({"error": error}, status=409, no_store=True)

    def read_json_payload(self) -> Dict[str, Any] | None:
        if self.request_content_type() != "application/json":
            self.send_investigation_error(
                "unsupported_media_type",
                "Content-Type must be application/json.",
                415,
            )
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:
            self.send_investigation_error(
                "invalid_request",
                "Content-Length header is required and must be a non-negative integer.",
                400,
            )
            return None
        if length > MAX_REQUEST_BODY_BYTES:
            self.send_investigation_error(
                "payload_too_large",
                "Request body exceeds the maximum allowed size.",
                413,
            )
            return None
        try:
            raw_body = self.rfile.read(length).decode("utf-8") if length else "{}"
            payload = json.loads(raw_body or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(
                f"[soc-forge-web] Invalid investigation JSON: "
                f"{type(exc).__name__}: {exc}"
            )
            self.send_investigation_error(
                "invalid_json",
                "Invalid JSON request body.",
                400,
            )
            return None
        if not isinstance(payload, dict):
            self.send_investigation_error(
                "invalid_request",
                "JSON request body must be an object.",
                400,
            )
            return None
        return payload

    @staticmethod
    def investigation_segments(path: str) -> list[str] | None:
        if path == INVESTIGATIONS_API_PREFIX:
            return []
        if not path.startswith(INVESTIGATIONS_API_PREFIX + "/"):
            return None
        suffix = path[len(INVESTIGATIONS_API_PREFIX) + 1 :]
        return suffix.split("/") if suffix else []

    @property
    def investigation_app(self) -> InvestigationWebApplication:
        return self.server.investigation_app  # type: ignore[attr-defined]

    def handle_investigation_error(
        self,
        exc: Exception,
        investigation_id: str | None = None,
    ) -> None:
        snapshot_errors = (
            (SnapshotNotFoundError, "snapshot_not_found", "Completed analysis snapshot not found.", 404),
            (InvalidSnapshotIdError, "invalid_snapshot_id", "Source analysis snapshot ID is invalid.", 400),
            (UnsupportedSnapshotSchemaError, "unsupported_snapshot_schema", "Completed analysis snapshot schema is unsupported.", 422),
            (SnapshotIntegrityError, "snapshot_integrity_error", "Completed analysis snapshot failed integrity validation.", 422),
            (SnapshotProvenanceMismatchError, "analysis_provenance_mismatch", "Completed analysis snapshot does not match this investigation.", 409),
            (SnapshotValidationError, "invalid_snapshot", "Completed analysis snapshot could not be validated.", 422),
        )
        for error_type, code, message, status in snapshot_errors:
            if isinstance(exc, error_type):
                print(
                    f"[soc-forge-web] Snapshot activation failed: "
                    f"{type(exc).__name__}: {exc}"
                )
                self.send_investigation_error(
                    code,
                    message,
                    status,
                    investigation_id=investigation_id,
                )
                return
        if isinstance(exc, HandoffRevisionConflictError):
            self.send_investigation_error(
                "revision_conflict",
                "The investigation changed in another session.",
                409,
                investigation_id=exc.investigation_id,
                latest={"revision": exc.authoritative_revision},
            )
            return
        handoff_errors = (
            (HandoffProvenanceMismatchError, "analysis_provenance_mismatch", 409),
            (InvestigationChangedDuringHandoffError, "revision_conflict", 409),
            (RequiredHandoffArtifactMissingError, "required_artifact_missing", 409),
            (UnsafeHandoffOutputPathError, "handoff_target_conflict", 409),
            (UnsafeHandoffArtifactPathError, "unsafe_source_artifact", 409),
            (HandoffBundleValidationError, "invalid_handoff_bundle", 422),
            (InvalidHandoffRequestError, "invalid_handoff_request", 400),
        )
        for error_type, code, status in handoff_errors:
            if isinstance(exc, error_type):
                self.send_investigation_error(
                    code,
                    self._handoff_error_message(code),
                    status,
                    investigation_id=investigation_id,
                )
                return
        reasoning_errors = (
            (InvalidHypothesisStatementError, "invalid_hypothesis_statement", 400),
            (AssessedHypothesisNotEditableError, "assessed_hypothesis_not_editable", 409),
            (InvalidReasoningAuthorError, "invalid_reasoning_author", 400),
            (InvalidHypothesisStateError, "invalid_hypothesis_state", 400),
            (InvalidAssessmentRationaleError, "invalid_assessment_rationale", 400),
            (InvalidDecisionTypeError, "invalid_decision_type", 400),
            (InvalidDecisionRationaleError, "invalid_decision_rationale", 400),
            (HypothesisEvidenceNotFoundError, "evidence_selection_not_found", 404),
            (HypothesisNotFoundError, "hypothesis_not_found", 404),
            (DecisionNotFoundError, "decision_not_found", 404),
            (DuplicateHypothesisError, "duplicate_hypothesis", 409),
            (DuplicateReasoningDecisionError, "duplicate_decision", 409),
            (InvalidHypothesisTransitionError, "invalid_hypothesis_transition", 409),
            (
                InvalidReasoningEvidenceClassificationError,
                "hypothesis_evidence_conflict",
                409,
            ),
            (DuplicateHypothesisEvidenceError, "hypothesis_evidence_conflict", 409),
            (
                HypothesisEvidenceRelationshipNotFoundError,
                "hypothesis_evidence_conflict",
                409,
            ),
            (ReasoningReferenceError, "reasoning_reference_not_found", 404),
            (LegacyDecisionMutationError, "legacy_decision_mutation_disabled", 410),
        )
        for error_type, code, status in reasoning_errors:
            if isinstance(exc, error_type):
                latest = None
                if investigation_id and isinstance(
                    exc, (AssessedHypothesisNotEditableError, LegacyDecisionMutationError)
                ):
                    current = self.investigation_app.get_investigation(investigation_id)
                    latest = {"revision": current["revision"]}
                self.send_investigation_error(
                    code,
                    self._reasoning_error_message(code),
                    status,
                    investigation_id=investigation_id,
                    latest=latest,
                )
                return
        response_action_errors = (
            (
                TerminalResponseActionError,
                "response_action_terminal",
                "The response action is in a terminal state.",
                409,
            ),
            (
                InvalidResponseActionTransitionError,
                "invalid_response_action_transition",
                "The response action lifecycle transition is invalid.",
                409,
            ),
            (
                ResponseActionNotFoundError,
                "response_action_not_found",
                "Response action not found.",
                404,
            ),
            (
                DuplicateResponseActionError,
                "duplicate_response_action",
                "Response action ID already exists.",
                409,
            ),
            (
                InvalidResponseActionFindingError,
                "invalid_response_action_finding",
                "A Finding relationship is invalid for this investigation.",
                400,
            ),
        )
        for error_type, code, message, status in response_action_errors:
            if isinstance(exc, error_type):
                self.send_investigation_error(
                    code,
                    message,
                    status,
                    investigation_id=investigation_id,
                )
                return
        finding_errors = (
            (
                SupersededFindingReadOnlyError,
                "finding_historical_read_only",
                "Superseded findings are read-only.",
                409,
            ),
            (
                FindingLifecycleError,
                "finding_lifecycle_conflict",
                "The finding lifecycle transition is invalid.",
                409,
            ),
            (FindingNotFoundError, "finding_not_found", "Finding not found.", 404),
            (DuplicateFindingError, "duplicate_finding", "Finding ID already exists.", 409),
            (
                InvalidFindingReferenceError,
                "invalid_finding_reference",
                "A finding relationship is invalid for this investigation.",
                400,
            ),
        )
        for error_type, code, message, status in finding_errors:
            if isinstance(exc, error_type):
                self.send_investigation_error(
                    code,
                    message,
                    status,
                    investigation_id=investigation_id,
                )
                return
        query_errors = (
            (InvalidTimelineRangeError, "invalid_time_range", 400),
            (UnsupportedTimelineFilterError, "invalid_filter", 400),
            (UnsupportedEntityTypeError, "unsupported_entity_type", 400),
            (InvalidEntityValueError, "invalid_entity_value", 400),
            (InvestigationEntityNotFoundError, "entity_not_found", 404),
            (
                InvestigationEntityIdentityCollisionError,
                "entity_identity_collision",
                409,
            ),
            (TimelineEntryNotFoundError, "timeline_entry_not_found", 404),
            (
                AmbiguousLegacyEvidenceIdentityError,
                "ambiguous_legacy_evidence",
                409,
            ),
            (
                AnalysisProvenanceMismatchError,
                "analysis_provenance_mismatch",
                409,
            ),
            (
                QuerySourceReferenceNotFoundError,
                "source_reference_not_found",
                409,
            ),
        )
        for error_type, code, status in query_errors:
            if isinstance(exc, error_type):
                self.send_investigation_error(
                    code,
                    self._query_error_message(code),
                    status,
                    investigation_id=investigation_id,
                )
                return
        evidence_errors = (
            (EvidenceAnalysisUnavailableError, "analysis_unavailable", 409),
            (
                EvidenceAnalysisProvenanceMismatchError,
                "analysis_provenance_mismatch",
                409,
            ),
            (UnsupportedEvidenceTypeError, "invalid_evidence_type", 400),
            (EvidenceCandidateNotFoundError, "evidence_candidate_not_found", 404),
            (EvidenceSelectionNotFoundError, "evidence_selection_not_found", 404),
            (InvalidEvidenceClassificationError, "invalid_classification", 400),
            (InvalidEvidenceRationaleError, "invalid_rationale", 400),
            (DuplicateEvidenceSelectionError, "duplicate_evidence_selection", 409),
            (EvidenceOutsideScopeError, "evidence_outside_scope", 409),
            (MissingInvestigationReferenceError, "evidence_reference_conflict", 409),
        )
        for error_type, code, status in evidence_errors:
            if isinstance(exc, error_type):
                self.send_investigation_error(
                    code,
                    self._evidence_error_message(code),
                    status,
                    investigation_id=investigation_id,
                )
                return
        if isinstance(exc, InvestigationConflictError):
            self.send_revision_conflict(investigation_id)
            return
        if isinstance(exc, InvestigationAlreadyExistsError):
            self.send_investigation_error(
                "investigation_exists",
                "An investigation with this ID already exists.",
                409,
                investigation_id=investigation_id,
            )
            return
        if isinstance(exc, InvestigationNotFoundError):
            self.send_investigation_error(
                "investigation_not_found",
                "Investigation not found.",
                404,
                investigation_id=investigation_id,
            )
            return
        if isinstance(exc, NoActiveAnalysisError):
            self.send_investigation_error(
                "no_active_analysis",
                str(exc),
                409,
            )
            return
        if isinstance(exc, InvalidStatusTransitionError):
            self.send_investigation_error(
                "invalid_status_transition",
                str(exc),
                409,
                investigation_id=investigation_id,
            )
            return
        if isinstance(exc, CorruptInvestigationRecordError):
            print(
                f"[soc-forge-web] Corrupt investigation record: "
                f"{type(exc).__name__}: {exc}"
            )
            self.send_investigation_error(
                "workspace_unavailable",
                "The investigation workspace could not be loaded.",
                500,
                investigation_id=investigation_id,
            )
            return
        if isinstance(
            exc,
            (
                InvestigationRequestError,
                InvestigationBootstrapError,
                InvestigationWorkspaceError,
                InvestigationRepositoryError,
                ValueError,
            ),
        ):
            self.send_investigation_error(
                "invalid_request",
                str(exc),
                400,
                investigation_id=investigation_id,
            )
            return
        print(
            f"[soc-forge-web] Investigation request failed: "
            f"{type(exc).__name__}: {exc}"
        )
        self.send_investigation_error(
            "internal_error",
            "Unable to process investigation request.",
            500,
            investigation_id=investigation_id,
        )

    @staticmethod
    def _handoff_error_message(code: str) -> str:
        return {
            "analysis_provenance_mismatch": "The active analysis does not match this investigation.",
            "revision_conflict": "The investigation changed during handoff export.",
            "required_artifact_missing": "A required analysis artifact is unavailable.",
            "handoff_target_conflict": "The handoff target already exists or is unavailable.",
            "unsafe_source_artifact": "A source analysis artifact is unavailable for safe export.",
            "invalid_handoff_bundle": "The handoff bundle is invalid.",
            "invalid_handoff_request": "The handoff request is invalid.",
        }[code]

    @staticmethod
    def _reasoning_error_message(code: str) -> str:
        return {
            "invalid_hypothesis_statement": "Hypothesis statement must be nonblank.",
            "invalid_reasoning_author": "Analyst author must be nonblank.",
            "invalid_hypothesis_state": "Unsupported hypothesis state.",
            "invalid_assessment_rationale": "Assessment rationale must be nonblank.",
            "invalid_decision_type": "Unsupported decision type.",
            "invalid_decision_rationale": "Decision rationale must be nonblank.",
            "evidence_selection_not_found": "Selected evidence not found.",
            "hypothesis_not_found": "Hypothesis not found.",
            "decision_not_found": "Decision not found.",
            "duplicate_hypothesis": "A hypothesis with this ID already exists.",
            "duplicate_decision": "A decision with this ID already exists.",
            "invalid_hypothesis_transition": "The hypothesis cannot make that transition.",
            "hypothesis_evidence_conflict": "The evidence relationship is not compatible.",
            "reasoning_reference_not_found": "A related reasoning reference was not found.",
            "assessed_hypothesis_not_editable": "Reopen the hypothesis before editing its statement.",
            "legacy_decision_mutation_disabled": "Use the reasoning decisions endpoint to record analyst decisions.",
        }[code]

    @staticmethod
    def _query_error_message(code: str) -> str:
        return {
            "invalid_time_range": "The timeline time range is invalid.",
            "invalid_filter": "A timeline filter is unsupported or invalid.",
            "unsupported_entity_type": "Unsupported entity type.",
            "invalid_entity_value": "Invalid entity value.",
            "entity_not_found": "Entity not found.",
            "entity_identity_collision": "Entity identity could not be resolved safely.",
            "timeline_entry_not_found": "Timeline entry not found.",
            "ambiguous_legacy_evidence": "Legacy evidence identity is ambiguous.",
            "analysis_provenance_mismatch": "The active analysis does not match this investigation.",
            "source_reference_not_found": "An investigation source reference is unavailable.",
        }[code]

    @staticmethod
    def timeline_filters(query: str) -> Dict[str, Any]:
        values = parse_qs(query, keep_blank_values=True)
        supported = {
            "start_time",
            "end_time",
            "entry_type",
            "host",
            "user",
            "ip",
            "process",
            "source_file",
            "rule_id",
            "attack_tactic",
            "attack_technique",
            "severity",
            "evidence_classification",
            "hypothesis_id",
            "case_id",
        }
        unknown = sorted(set(values).difference(supported))
        if unknown:
            raise UnsupportedTimelineFilterError(
                f"Unsupported timeline filter: {unknown[0]}"
            )
        controlled = {
            "severity": {"critical", "high", "medium", "low"},
            "evidence_classification": {
                "supporting",
                "contradicting",
                "context",
            },
        }
        for key, allowed in controlled.items():
            if key in values and any(
                item.casefold() not in allowed for item in values[key] if item
            ):
                raise UnsupportedTimelineFilterError(
                    f"Invalid value for timeline filter: {key}"
                )
        result: Dict[str, Any] = {}
        for key, items in values.items():
            if key == "entry_type":
                result["entry_types"] = tuple(item for item in items if item)
            elif len(items) != 1:
                raise UnsupportedTimelineFilterError(
                    f"Timeline filter {key} must appear once"
                )
            elif items[0]:
                result[key] = items[0]
        return result

    @staticmethod
    def _evidence_error_message(code: str) -> str:
        return {
            "analysis_unavailable": "Source evidence requires the matching active analysis.",
            "analysis_provenance_mismatch": "The active analysis does not match this investigation.",
            "invalid_evidence_type": "Unsupported evidence type.",
            "evidence_candidate_not_found": "Evidence candidate not found.",
            "evidence_selection_not_found": "Selected evidence not found.",
            "invalid_classification": "Invalid evidence classification.",
            "invalid_rationale": "Evidence rationale must be nonblank.",
            "duplicate_evidence_selection": "Evidence is already selected.",
            "evidence_outside_scope": "Evidence is outside the investigation case scope.",
            "evidence_reference_conflict": "Evidence is still referenced by investigation state.",
        }[code]

    def handle_investigation_post(
        self, segments: list[str], payload: Dict[str, Any]
    ) -> bool:
        investigation_id = segments[0] if segments else None
        reasoning_mutation = (
            len(segments) >= 2
            and segments[1] in {"hypotheses", "reasoning"}
        )
        try:
            if not segments:
                self.send_json(
                    self.investigation_app.create_investigation(payload),
                    status=201,
                )
                return True
            if len(segments) == 3 and segments[1:] == ["source-analysis", "load"]:
                if payload:
                    raise InvestigationRequestError(
                        "Source analysis activation does not accept request fields."
                    )
                result = self.investigation_app.load_source_analysis(investigation_id)
                self.send_json(result, no_store=True)
                return True
            if len(segments) == 3 and segments[1:] == ["handoff", "export"]:
                result = self.investigation_app.export_handoff(
                    investigation_id, payload
                )
                self.send_json(result, no_store=True)
                return True
            if len(segments) == 3 and segments[1:] == ["handoff", "validate"]:
                result = self.investigation_app.validate_handoff(investigation_id, payload)
                self.send_json(result, no_store=True)
                return True
            if len(segments) == 2 and segments[1] == "owner":
                result = self.investigation_app.assign_owner(investigation_id, payload)
            elif len(segments) == 2 and segments[1] == "status":
                result = self.investigation_app.change_status(investigation_id, payload)
            elif len(segments) == 2 and segments[1] == "reopen":
                result = self.investigation_app.reopen(investigation_id, payload)
            elif len(segments) == 2 and segments[1] == "annotations":
                result = self.investigation_app.add_annotation(investigation_id, payload)
            elif len(segments) == 2 and segments[1] == "response-actions":
                result = self.investigation_app.create_response_action(
                    investigation_id, payload
                )
                self.send_json(result, status=201, no_store=True)
                return True
            elif (
                len(segments) == 4
                and segments[1] == "response-actions"
                and segments[3] == "transition"
            ):
                result = self.investigation_app.transition_response_action(
                    investigation_id, segments[2], payload
                )
                self.send_json(result, no_store=True)
                return True
            elif len(segments) == 2 and segments[1] == "findings":
                result = self.investigation_app.create_finding(
                    investigation_id, payload
                )
                self.send_json(result, status=201, no_store=True)
                return True
            elif (
                len(segments) == 4
                and segments[1] == "findings"
                and segments[3] == "supersede"
            ):
                result = self.investigation_app.supersede_finding(
                    investigation_id, segments[2], payload
                )
                self.send_json(result, no_store=True)
                return True
            elif len(segments) == 2 and segments[1] == "hypotheses":
                result = self.investigation_app.create_hypothesis(
                    investigation_id, payload
                )
                self.send_json(result, status=201, no_store=True)
                return True
            elif (
                len(segments) == 4
                and segments[1] == "hypotheses"
                and segments[3] in {
                    "supporting-evidence",
                    "contradicting-evidence",
                }
            ):
                relationship = (
                    "supporting"
                    if segments[3] == "supporting-evidence"
                    else "contradicting"
                )
                result = self.investigation_app.add_hypothesis_evidence(
                    investigation_id, segments[2], relationship, payload
                )
            elif (
                len(segments) == 4
                and segments[1] == "hypotheses"
                and segments[3] == "assess"
            ):
                result = self.investigation_app.assess_hypothesis(
                    investigation_id, segments[2], payload
                )
            elif (
                len(segments) == 4
                and segments[1] == "hypotheses"
                and segments[3] == "reopen"
            ):
                result = self.investigation_app.reopen_hypothesis(
                    investigation_id, segments[2], payload
                )
            elif (
                len(segments) == 3
                and segments[1:] == ["reasoning", "decisions"]
            ):
                result = self.investigation_app.record_reasoning_decision(
                    investigation_id, payload
                )
                self.send_json(result, status=201, no_store=True)
                return True
            elif len(segments) == 2 and segments[1] == "decisions":
                result = self.investigation_app.record_decision(investigation_id, payload)
            elif (
                len(segments) == 3
                and segments[1:] == ["evidence", "selections"]
            ):
                result = self.investigation_app.select_evidence(
                    investigation_id, payload
                )
                self.send_json(result, status=201)
                return True
            else:
                return False
            self.send_json(result, no_store=reasoning_mutation)
            return True
        except Exception as exc:
            self.handle_investigation_error(exc, investigation_id)
            return True
    def request_content_type(self) -> str:
        return str(self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()

    def _handle_ingest_bundle(self, parsed, *, preview: bool = False) -> None:
        if self.request_content_type() != "multipart/form-data":
            self.send_json_error("Multi-file uploads must use multipart form data.", status=400)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0:
            self.send_json_error(
                "Content-Length header is required and must be a positive integer.", status=400
            )
            return
        if length > MAX_UPLOAD_BYTES:
            self.send_json_error("Bundle upload exceeds the 50 MB limit.", status=413)
            return

        body = self.rfile.read(length)
        try:
            files = parse_ingest_bundle(body, str(self.headers.get("Content-Type") or ""))
            if sum(len(item["content"]) for item in files) > MAX_UPLOAD_BYTES:
                self.send_json_error("Bundle upload exceeds the 50 MB limit.", status=413)
                return
            result = analyze_ingest_bundle(files, self.out_dir, preview=preview)
        except IngestUploadError as exc:
            payload: Dict[str, Any] = {"error": str(exc)}
            if exc.diagnostics:
                payload["diagnostics"] = exc.diagnostics
            self.send_json(payload, status=exc.status)
            return
        except Exception as exc:
            print(f"[soc-forge-web] Unable to analyze telemetry bundle: {type(exc).__name__}: {exc}")
            self.send_json_error("Unable to analyze telemetry bundle.", status=500)
            return

        if preview:
            self.send_json(result)
            return
        self.server.active_analysis_result = getattr(  # type: ignore[attr-defined]
            result, "analysis_result", None
        )
        self.send_json({
            "files": result.get("ingested_files", []),
            "event_count": result.get("generated_event_count", 0),
            "diagnostics": getattr(
                getattr(result, "analysis_result", None), "ingest_diagnostics", []
            ),
            "workspace": result,
        })

    def _handle_ingest(self, parsed, *, preview: bool = False) -> None:
        raw_filename = self.headers.get("X-Filename") or ""
        try:
            filename = sanitize_upload_filename(unquote(raw_filename))
        except IngestUploadError as exc:
            self.send_json_error(str(exc), status=exc.status)
            return

        input_format = parse_qs(parsed.query).get("format", [None])[0]
        if input_format is not None and input_format not in UPLOAD_FORMAT_OVERRIDES:
            self.send_json_error("Unsupported format override.", status=400)
            return
        if (
            Path(filename).suffix.lower() in UPLOAD_TEXT_LOG_SUFFIXES
            and input_format not in UPLOAD_TEXT_LOG_FORMATS
        ):
            self.send_json_error(
                "Choose a log format for .log/.txt files: Linux SSH auth log, "
                "Linux auditd, or nginx access log.",
                status=400,
            )
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0:
            self.send_json_error(
                "Content-Length header is required and must be a positive integer.",
                status=400,
            )
            return
        if length > MAX_UPLOAD_BYTES:
            self.send_json_error("Uploaded file exceeds the maximum allowed size.", status=413)
            return

        file_bytes = self.rfile.read(length)

        try:
            if preview:
                self.send_json(run_ingest_preview(file_bytes, filename, input_format=input_format))
                return
            workspace = run_ingest_upload(file_bytes, filename, self.out_dir, input_format=input_format)
        except IngestUploadError as exc:
            payload: Dict[str, Any] = {"error": str(exc)}
            if exc.diagnostics:
                payload["diagnostics"] = exc.diagnostics
            self.send_json(payload, status=exc.status)
            return
        except Exception as exc:
            print(f"[soc-forge-web] Unable to ingest uploaded file: {type(exc).__name__}: {exc}")
            self.send_json_error("Unable to ingest uploaded file.", status=500)
            return

        self.server.active_analysis_result = getattr(  # type: ignore[attr-defined]
            workspace, "analysis_result", None
        )
        analysis_result = getattr(workspace, "analysis_result", None)
        self.send_json({
            "filename": filename,
            "event_count": getattr(analysis_result, "event_count", 0),
            "diagnostics": getattr(analysis_result, "ingest_diagnostics", []),
            "workspace": workspace,
        })

    def send_file(self, path: Path, content_type: str | None = None) -> None:
        if not path.exists() or not path.is_file():
            self.send_error(404, "File not found")
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_security_headers()
        if STATIC_DIR in path.resolve().parents or path.resolve() == STATIC_DIR / "index.html":
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        if not self.require_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            return
        if parsed.path.startswith("/api/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            return
        self.send_error(404, "Not found")

    def do_POST(self) -> None:
        if not self.require_auth():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path == "/api/scenario":
            if self.request_content_type() != "application/json":
                self.send_json_error("Content-Type must be application/json", status=415)
                return

            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0:
                self.send_json_error("Content-Length header is required and must be a non-negative integer.", status=400)
                return
            if length > MAX_REQUEST_BODY_BYTES:
                self.send_json_error("Request body exceeds the maximum allowed size.", status=413)
                return

            try:
                raw_body = self.rfile.read(length).decode("utf-8") if length else "{}"
                payload = json.loads(raw_body or "{}")
                scenario = str(payload.get("scenario") or "")
                workspace = run_demo_scenario(scenario, self.out_dir)
                self.server.active_analysis_result = getattr(  # type: ignore[attr-defined]
                    workspace, "analysis_result", None
                )
            except json.JSONDecodeError as exc:
                print(f"[soc-forge-web] Invalid JSON for /api/scenario: {exc}")
                self.send_json_error("Invalid JSON request body", status=400)
                return
            except ValueError as exc:
                print(f"[soc-forge-web] Invalid scenario request: {exc}")
                self.send_json({"error": "Invalid scenario", "scenarios": WEB_SCENARIOS}, status=400)
                return
            except Exception as exc:
                print(f"[soc-forge-web] Unable to run scenario: {type(exc).__name__}: {exc}")
                self.send_json_error("Unable to run scenario", status=500)
                return

            self.send_json({"scenario": scenario, "workspace": workspace})
            return

        if path in {"/api/ingest", "/api/ingest/preview"}:
            self._handle_ingest(parsed, preview=path.endswith("/preview"))
            return

        if path in {"/api/ingest/bundle", "/api/ingest/bundle/preview"}:
            self._handle_ingest_bundle(parsed, preview=path.endswith("/preview"))
            return

        segments = self.investigation_segments(path)
        if segments is not None:
            payload = self.read_json_payload()
            if payload is None:
                return
            if self.handle_investigation_post(segments, payload):
                return
            self.send_error(405, "Method not allowed")
            return

        self.send_error(404, "Not found")

    def do_GET(self) -> None:
        if not self.require_auth():
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path == "/" or path == "/index.html":
            self.send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return

        if path.startswith("/static/"):
            requested = path.removeprefix("/static/")
            if "/" in requested or ".." in requested:
                self.send_error(404, "File not found")
                return
            self.send_file(STATIC_DIR / requested)
            return

        if path == "/api/operations-queue":
            try:
                payload = self.investigation_app.get_operations_queue()
            except InvestigationRepositoryError as exc:
                print(
                    f"[soc-forge-web] Unable to project operations queue: "
                    f"{type(exc).__name__}: {exc}"
                )
                self.send_json(
                    {"error": "Unable to load analyst operations queue"},
                    status=500,
                    no_store=True,
                )
                return
            self.send_json(payload, no_store=True)
            return
        if path.startswith("/api/operations-queue/"):
            queue_item_id = path.removeprefix("/api/operations-queue/")
            if not queue_item_id or "/" in queue_item_id:
                self.send_json(
                    {"error": "Operations queue item not found"},
                    status=404,
                    no_store=True,
                )
                return
            try:
                payload = self.investigation_app.get_operations_queue_item(
                    queue_item_id
                )
            except KeyError:
                self.send_json(
                    {"error": "Operations queue item not found"},
                    status=404,
                    no_store=True,
                )
                return
            except InvestigationRepositoryError as exc:
                print(
                    f"[soc-forge-web] Unable to load operations queue item: "
                    f"{type(exc).__name__}: {exc}"
                )
                self.send_json(
                    {"error": "Unable to load analyst operations queue"},
                    status=500,
                    no_store=True,
                )
                return
            self.send_json(payload, no_store=True)
            return

        if path == "/api/security-analysis":
            payload = {
                "overview": asdict(self.server.threat_activity.summarize()),
                "attack": asdict(self.server.attack_activity.summarize()),
                "relationships": asdict(
                    self.server.cross_investigation.summarize()
                ),
                "timeline": asdict(self.server.temporal_analysis.analyze()),
                "hunts": asdict(self.server.hunt_workspace.summarize()),
            }
            self.send_json(payload, no_store=True)
            return
        if path == "/api/security-analysis/entity":
            query = parse_qs(parsed.query)
            entity_type = query.get("type", [""])[0]
            value = query.get("value", [""])[0]
            try:
                payload = asdict(self.server.entity_explorer.search(
                    entity_type, value
                ))
            except (InvalidEntityValueError, UnsupportedEntityTypeError) as exc:
                self.send_json(
                    {"error": str(exc)}, status=400, no_store=True
                )
                return
            self.send_json(payload, no_store=True)
            return
        if path == "/api/security-analysis/entities":
            self.send_json(
                asdict(self.server.entity_explorer.discover()), no_store=True
            )
            return
        if path == "/api/reporting":
            self.send_json({
                "reports": [asdict(row) for row in self.server.report_center.list_reports()],
                "investigations": [asdict(row) for row in self.server.investigation_reports.list_investigations()],
                "executive": asdict(self.server.executive_summary.summarize()),
                "exports": [
                    {"filename": name, "available": (self.out_dir / name).is_file()}
                    for name in (
                        "report.html", "cases.json", "alerts.json",
                        "hunts.json", "reconstructions.json",
                    )
                ],
            }, no_store=True)
            return
        if path.startswith("/api/reporting/investigations/"):
            investigation_id = path.removeprefix("/api/reporting/investigations/")
            if not investigation_id or "/" in investigation_id:
                self.send_json({"error": "Investigation report not found"}, status=404, no_store=True)
                return
            try:
                payload = asdict(self.server.investigation_reports.build(investigation_id))
            except InvestigationNotFoundError:
                self.send_json({"error": "Investigation report not found"}, status=404, no_store=True)
                return
            self.send_json(payload, no_store=True)
            return
        if path == "/api/system":
            self.send_json({
                "status": asdict(self.server.system_workspace.platform_status()),
                "configuration": asdict(self.server.system_workspace.configuration()),
                "health": asdict(self.server.system_workspace.rule_asset_health()),
                "storage": asdict(self.server.system_workspace.storage()),
                "environment": asdict(self.server.system_workspace.environment()),
                "about": {
                    "product": "SOC-Forge",
                    "description": "Security Operations Platform",
                    "version": self.server.system_workspace.version,
                    "capabilities": (
                        "Detection engineering", "Durable Investigations",
                        "Operations prioritization", "Security Analysis",
                        "Reporting and structured Handoff",
                    ),
                    "remediation_boundary": "SOC-Forge does not execute remediation.",
                },
            }, no_store=True)
            return

        workspace = load_workspace(self.out_dir)
        if path == "/api/summary":
            self.send_json(workspace["summary"])
            return
        if path == "/api/cases":
            self.send_json(workspace["cases"])
            return
        if path == "/api/alerts":
            self.send_json(workspace["alerts"])
            return
        if path == "/api/hunts":
            self.send_json(workspace["hunts"])
            return
        if path == "/api/detection-scorecard":
            self.send_json(workspace["detection_scorecard"])
            return
        if path == "/api/reconstructions":
            self.send_json(workspace["reconstructions"])
            return
        if path == "/api/workspace":
            self.send_json(workspace)
            return
        if path == "/api/scenarios":
            self.send_json([{"id": key, "label": value} for key, value in WEB_SCENARIOS.items()])
            return
        segments = self.investigation_segments(path)
        if segments is not None:
            try:
                if not segments:
                    self.send_json(self.investigation_app.list_investigations())
                    return
                if len(segments) == 2 and segments[1] == "summary":
                    self.send_json(
                        self.investigation_app.get_investigation_summary(
                            segments[0]
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1:] == ["handoff", "preview"]:
                    self.send_json(
                        self.investigation_app.preview_handoff(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1:] == ["handoff", "manifest"]:
                    self.send_json(
                        self.investigation_app.get_handoff_manifest(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "case-relationships":
                    self.send_json(
                        self.investigation_app.get_case_relationships(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "replay":
                    self.send_json(
                        self.investigation_app.get_replay(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "timeline":
                    self.send_json(
                        self.investigation_app.get_timeline(
                            segments[0], self.timeline_filters(parsed.query)
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1] == "timeline":
                    self.send_json(
                        self.investigation_app.get_timeline_entry(
                            segments[0], unquote(segments[2])
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "entities":
                    entity_type = (
                        parse_qs(parsed.query, keep_blank_values=True)
                        .get("type", [None])[0]
                        or None
                    )
                    self.send_json(
                        self.investigation_app.list_query_entities(
                            segments[0], entity_type
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1] == "entities":
                    self.send_json(
                        self.investigation_app.get_query_entity(
                            segments[0],
                            unquote(segments[2]),
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 4 and segments[1] == "entities":
                    category = unquote(segments[3])
                    if category not in {
                        "events", "alerts", "cases", "evidence",
                        "hypotheses", "timeline", "related",
                    }:
                        self.send_json(
                            {
                                "error": {
                                    "code": "deprecated_entity_route",
                                    "message": (
                                        "Raw-value entity routes are no longer supported."
                                    ),
                                }
                            },
                            status=410,
                            no_store=True,
                        )
                        return
                    self.send_json(
                        self.investigation_app.get_entity_pivot(
                            segments[0],
                            unquote(segments[2]),
                            category,
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 5 and segments[1] == "entities":
                    self.send_json(
                        {"error": {"code": "deprecated_entity_route", "message": "Raw-value entity routes are no longer supported."}},
                        status=410,
                        no_store=True,
                    )
                    return
                if (
                    len(segments) == 3
                    and segments[1:] == ["evidence", "candidates"]
                ):
                    evidence_type = parse_qs(parsed.query).get("type", [None])[0]
                    self.send_json(
                        self.investigation_app.list_evidence_candidates(
                            segments[0], evidence_type
                        )
                    )
                    return
                if (
                    len(segments) == 4
                    and segments[1:3] == ["evidence", "candidates"]
                ):
                    raw_sensitive = parse_qs(parsed.query).get(
                        "include_sensitive", ["false"]
                    )[0]
                    if raw_sensitive not in {"true", "false"}:
                        raise InvestigationRequestError(
                            "include_sensitive must be true or false"
                        )
                    self.send_json(
                        self.investigation_app.get_evidence_candidate(
                            segments[0],
                            segments[3],
                            include_sensitive=raw_sensitive == "true",
                        ),
                        no_store=True,
                    )
                    return
                if (
                    len(segments) == 3
                    and segments[1:] == ["evidence", "selections"]
                ):
                    self.send_json(
                        self.investigation_app.list_evidence_selections(segments[0])
                    )
                    return
                if len(segments) == 2 and segments[1] == "response-actions":
                    self.send_json(
                        self.investigation_app.list_response_actions(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1] == "response-actions":
                    self.send_json(
                        self.investigation_app.get_response_action(
                            segments[0], segments[2]
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "findings":
                    self.send_json(
                        self.investigation_app.list_findings(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1] == "findings":
                    self.send_json(
                        self.investigation_app.get_finding(
                            segments[0], segments[2]
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "reasoning":
                    self.send_json(
                        self.investigation_app.get_reasoning_summary(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 2 and segments[1] == "hypotheses":
                    self.send_json(
                        self.investigation_app.list_hypotheses(segments[0]),
                        no_store=True,
                    )
                    return
                if len(segments) == 3 and segments[1] == "hypotheses":
                    self.send_json(
                        self.investigation_app.get_hypothesis(
                            segments[0], segments[2]
                        ),
                        no_store=True,
                    )
                    return
                if (
                    len(segments) == 3
                    and segments[1:] == ["reasoning", "decisions"]
                ):
                    self.send_json(
                        self.investigation_app.list_reasoning_decisions(
                            segments[0]
                        ),
                        no_store=True,
                    )
                    return
                if (
                    len(segments) == 4
                    and segments[1:3] == ["reasoning", "decisions"]
                ):
                    self.send_json(
                        self.investigation_app.get_reasoning_decision(
                            segments[0], segments[3]
                        ),
                        no_store=True,
                    )
                    return
                if len(segments) == 1:
                    self.send_json(
                        self.investigation_app.get_investigation(segments[0])
                    )
                    return
            except Exception as exc:
                self.handle_investigation_error(exc, segments[0] if segments else None)
                return
            self.send_error(404, "Not found")
            return


        if path == "/artifact":
            name = parse_qs(parsed.query).get("file", [""])[0]
            artifact = safe_artifact_path(self.out_dir, name)
            if artifact is None:
                self.send_error(404, "Artifact not allowed")
                return
            self.send_file(artifact)
            return

        self.send_error(404, "Not found")

    def do_PUT(self) -> None:
        if not self.require_auth():
            return
        path = unquote(urlparse(self.path).path)
        segments = self.investigation_segments(path)
        if segments is None:
            self.send_error(501, "Unsupported method")
            return
        is_annotation = len(segments) == 3 and segments[1] == "annotations"
        is_evidence = (
            len(segments) == 4
            and segments[1:3] == ["evidence", "selections"]
        )
        is_hypothesis = len(segments) == 3 and segments[1] == "hypotheses"
        is_finding = len(segments) == 3 and segments[1] == "findings"
        if not (is_annotation or is_evidence or is_hypothesis or is_finding):
            self.send_error(405, "Method not allowed")
            return
        payload = self.read_json_payload()
        if payload is None:
            return
        try:
            if is_finding:
                result = self.investigation_app.update_finding(
                    segments[0], segments[2], payload
                )
            elif is_hypothesis:
                result = self.investigation_app.edit_hypothesis(
                    segments[0], segments[2], payload
                )
            elif is_annotation:
                result = self.investigation_app.update_annotation(
                    segments[0], segments[2], payload
                )
            else:
                result = self.investigation_app.update_evidence(
                    segments[0], segments[3], payload
                )
            self.send_json(result, no_store=is_hypothesis or is_finding)
        except Exception as exc:
            self.handle_investigation_error(exc, segments[0])

    def do_DELETE(self) -> None:
        if not self.require_auth():
            return
        path = unquote(urlparse(self.path).path)
        segments = self.investigation_segments(path)
        if segments is None:
            self.send_error(501, "Unsupported method")
            return
        is_workspace = len(segments) == 1
        is_annotation = len(segments) == 3 and segments[1] == "annotations"
        is_evidence = (
            len(segments) == 4
            and segments[1:3] == ["evidence", "selections"]
        )
        is_hypothesis_evidence = (
            len(segments) == 5
            and segments[1] == "hypotheses"
            and segments[3] in {"supporting-evidence", "contradicting-evidence"}
        )
        if not (is_workspace or is_annotation or is_evidence or is_hypothesis_evidence):
            self.send_error(405, "Method not allowed")
            return
        payload = self.read_json_payload()
        if payload is None:
            return
        try:
            if is_hypothesis_evidence:
                relationship = (
                    "supporting"
                    if segments[3] == "supporting-evidence"
                    else "contradicting"
                )
                result = self.investigation_app.remove_hypothesis_evidence(
                    segments[0], segments[2], segments[4], relationship, payload
                )
            elif is_workspace:
                result = self.investigation_app.delete_investigation(segments[0], payload)
            elif is_annotation:
                result = self.investigation_app.remove_annotation(
                    segments[0], segments[2], payload
                )
            else:
                result = self.investigation_app.remove_evidence(
                    segments[0], segments[3], payload
                )
            self.send_json(result, no_store=is_hypothesis_evidence)
        except Exception as exc:
            self.handle_investigation_error(exc, segments[0])


def is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


def warn_if_non_loopback(host: str, auth_token: str | None) -> None:
    if is_loopback_host(host):
        return
    if auth_token:
        return
    print("WARNING: SOC-Forge web UI has no authentication.")
    print("Binding to a non-loopback host may expose investigation data and generated artifacts.")
    print("Set SOC_FORGE_WEB_TOKEN or pass --auth-token to require credentials.")


def make_server(
    host: str,
    port: int,
    out_dir: Path,
    workspace_root: Path | None = None,
    *,
    workspace_clock: Any = None,
    bootstrap_clock: Any = None,
    auth_token: str | None = None,
) -> ThreadingHTTPServer:
    class Handler(SocForgeWebHandler):
        pass

    Handler.out_dir = out_dir
    Handler.auth_token = auth_token
    server = ThreadingHTTPServer((host, port), Handler)
    resolved_workspace_root = resolve_workspace_root(out_dir, workspace_root)
    repository = InvestigationRepository(resolved_workspace_root)
    service = (
        InvestigationWorkspaceService(repository, clock=workspace_clock)
        if workspace_clock is not None
        else InvestigationWorkspaceService(repository)
    )
    adapter = (
        InvestigationBootstrapAdapter(service, clock=bootstrap_clock)
        if bootstrap_clock is not None
        else InvestigationBootstrapAdapter(service)
    )
    server.active_analysis_result = None  # type: ignore[attr-defined]
    server.workspace_root = resolved_workspace_root  # type: ignore[attr-defined]
    server.investigation_app = InvestigationWebApplication(  # type: ignore[attr-defined]
        bootstrap_adapter=adapter,
        workspace_service=service,
        analysis_provider=lambda: server.active_analysis_result,  # type: ignore[attr-defined]
        handoff_root=out_dir / "handoffs",
        snapshot_store=CompletedAnalysisSnapshotStore(out_dir),
        analysis_activator=lambda result: setattr(
            server, "active_analysis_result", result
        ),
    )
    analysis_provider = lambda: server.active_analysis_result  # type: ignore[attr-defined]
    server.threat_activity = ThreatActivityOverviewService(  # type: ignore[attr-defined]
        repository, analysis_provider
    )
    server.entity_observations = EntityObservationService(  # type: ignore[attr-defined]
        repository, analysis_provider
    )
    server.entity_explorer = EntityExplorerService(  # type: ignore[attr-defined]
        server.entity_observations
    )
    server.attack_activity = AttackActivityService(  # type: ignore[attr-defined]
        repository, analysis_provider
    )
    server.cross_investigation = CrossInvestigationAnalysisService(  # type: ignore[attr-defined]
        server.entity_observations, server.attack_activity
    )
    server.temporal_analysis = TemporalAnalysisService(  # type: ignore[attr-defined]
        repository, analysis_provider
    )
    server.hunt_workspace = HuntWorkspaceService(  # type: ignore[attr-defined]
        server.entity_explorer, server.attack_activity,
        server.temporal_analysis, analysis_provider,
    )
    operational = OperationalSummaryService(
        OperationsPrioritizationService(OperationsQueueService(repository))
    )
    server.report_center = ReportCenterService(out_dir)  # type: ignore[attr-defined]
    server.investigation_reports = InvestigationReportService(  # type: ignore[attr-defined]
        repository, analysis_provider
    )
    server.executive_summary = ExecutiveSummaryService(  # type: ignore[attr-defined]
        operational, server.threat_activity, server.attack_activity
    )
    server.system_workspace = SystemWorkspaceService(  # type: ignore[attr-defined]
        repository, output_path=out_dir, web_assets_path=STATIC_DIR
    )
    return server


def main() -> int:
    parser = argparse.ArgumentParser(prog="soc-forge-web", description="Local SOC-Forge web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind")
    parser.add_argument("--port", type=int, default=8765, help="Port to bind")
    parser.add_argument("--out-dir", default="out", help="Directory containing SOC-Forge output artifacts")
    parser.add_argument(
        "--auth-token",
        default=os.environ.get("SOC_FORGE_WEB_TOKEN"),
        help="Shared secret required (as an HTTP Basic Auth password) to access the web UI. "
        "Defaults to the SOC_FORGE_WEB_TOKEN environment variable.",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    warn_if_non_loopback(args.host, args.auth_token)
    server = make_server(args.host, args.port, out_dir, auth_token=args.auth_token)
    print(f"SOC-Forge web UI running at http://{args.host}:{args.port}")
    print(f"Reading artifacts from: {out_dir}")
    print(f"Investigation workspaces: {server.workspace_root}")
    print(f"Authentication: {'enabled' if args.auth_token else 'disabled'}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping SOC-Forge web UI.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
