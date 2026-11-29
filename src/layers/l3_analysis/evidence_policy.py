"""Conservative R03/R04 evidence gate shared by scoring and final consumers.

Only the internal CodeQL SARIF adapter produces validated flow records. LLM
judgements, legacy booleans and call-graph/regex hints are not proof. Hashes
bind a record to its referenced source files; they provide integrity, NOT
cryptographic authentication or a claim of whole-program soundness.

This first remediation intentionally supplies no automatic negative verifier:
absence of a flow or a suspected sanitizer cannot exclude a finding.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

EVIDENCE_SCHEMA_VERSION = 2
VALIDATOR = "codeql-sarif-v2"

# Explicitly supported security taint rules. A generic path-problem may describe
# control flow rather than attacker-controlled data; it must not confirm.
FLOW_RULE_CWES = {
    "py/code-injection": "CWE-94",
    "py/command-line-injection": "CWE-78",
    "py/sql-injection": "CWE-89",
    "py/path-injection": "CWE-22",
    "py/reflective-xss": "CWE-79",
    "py/full-ssrf": "CWE-918",
    "js/code-injection": "CWE-94",
    "js/command-line-injection": "CWE-78",
    "js/sql-injection": "CWE-89",
    "js/path-injection": "CWE-22",
    "js/reflected-xss": "CWE-79",
    "js/request-forgery": "CWE-918",
    "java/command-line-injection": "CWE-78",
    "java/sql-injection": "CWE-89",
    "java/path-injection": "CWE-22",
    "java/xss": "CWE-79",
    "java/ssrf": "CWE-918",
    "go/command-injection": "CWE-78",
    "go/sql-injection": "CWE-89",
    "go/path-injection": "CWE-22",
}


def _digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _relative_file(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and str(path) == value


def _location(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and _relative_file(value.get("file"))
        and type(value.get("line")) is int
        and value["line"] > 0
    )


def _read_source(root: Path, name: str) -> bytes:
    resolved_root = root.resolve(strict=True)
    target = (resolved_root / name).resolve(strict=True)
    target.relative_to(resolved_root)
    if not target.is_file() or target.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Source evidence file is not a bounded regular file")
    return target.read_bytes()


def build_codeql_flow_evidence(
    path: list[dict[str, Any]],
    rule_id: str,
    tool_version: str,
    source_path: Path,
) -> dict[str, Any] | None:
    """Normalize ONE tool-reported taint thread, never concatenate branches.

    Caller must be the internal SARIF adapter and must first validate the rule
    descriptor's path-problem kind. Unsupported/missing semantics stay hints.
    """
    if (
        not isinstance(rule_id, str)
        or rule_id not in FLOW_RULE_CWES
        or not isinstance(tool_version, str)
        or not tool_version.strip()
    ):
        return None
    if (
        not isinstance(path, list)
        or not 2 <= len(path) <= 1000
        or not all(_location(p) for p in path)
    ):
        return None
    normalized = [{"file": p["file"], "line": p["line"]} for p in path]
    files = {}
    try:
        for name in sorted({p["file"] for p in normalized}):
            content = _read_source(source_path, name)
            if any(p["line"] > len(content.splitlines()) for p in normalized if p["file"] == name):
                return None
            files[name] = hashlib.sha256(content).hexdigest()
    except (OSError, ValueError, RuntimeError):
        return None
    record = {
        "evidence_schema_version": EVIDENCE_SCHEMA_VERSION,
        "origin": "codeql",
        "validator": VALIDATOR,
        "semantic_kind": "taint_flow",
        "verification_status": "validated",
        "rule_id": rule_id,
        "rule_kind": "path-problem",
        "tool_version": tool_version,
        "source": normalized[0],
        "sink": normalized[-1],
        "path": normalized,
        "snapshot_files": files,
        "snapshot_id": _digest(files),
        "snapshot_scope": "referenced_files",
        "has_source": True,
        "has_sink": True,
        "has_sanitizer": False,
        "path_length": len(normalized),
        "limitations": [
            "tool_modeled_taint_flow_not_runtime_reproduction",
            "snapshot_covers_referenced_files_only",
        ],
    }
    record["evidence_id"] = _digest(record)
    return record


def is_validated_flow_evidence(record: Any, source_path: Path | None = None) -> bool:
    """Validate the internal adapter schema, integrity and optional live snapshot."""
    if not isinstance(record, dict):
        return False
    if (
        record.get("evidence_schema_version") != EVIDENCE_SCHEMA_VERSION
        or record.get("origin") != "codeql"
        or record.get("validator") != VALIDATOR
        or record.get("semantic_kind") != "taint_flow"
        or record.get("verification_status") != "validated"
        or not isinstance(record.get("rule_id"), str)
        or record.get("rule_id") not in FLOW_RULE_CWES
        or record.get("rule_kind") != "path-problem"
        or not isinstance(record.get("tool_version"), str)
        or not record["tool_version"].strip()
        or record.get("has_sanitizer") is not False
        or record.get("has_source") is not True
        or record.get("has_sink") is not True
        or record.get("snapshot_scope") != "referenced_files"
    ):
        return False
    path = record.get("path")
    if (
        not isinstance(path, list)
        or not 2 <= len(path) <= 1000
        or not all(_location(p) for p in path)
    ):
        return False
    if record.get("source") != path[0] or record.get("sink") != path[-1]:
        return False
    files = record.get("snapshot_files")
    if not isinstance(files, dict) or set(files) != {p["file"] for p in path}:
        return False
    if not all(
        isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h)
        for h in files.values()
    ):
        return False
    try:
        if record.get("snapshot_id") != _digest(files):
            return False
        unsigned = {key: value for key, value in record.items() if key != "evidence_id"}
        if record.get("evidence_id") != _digest(unsigned):
            return False
        if source_path is not None:
            for name, expected in files.items():
                if hashlib.sha256(_read_source(source_path, name)).hexdigest() != expected:
                    return False
    except (OSError, ValueError, TypeError, RuntimeError):
        return False
    return True


def flow_matches_finding(record: dict[str, Any], finding: Any) -> bool:
    """No nearby-line or same-file borrowing from an unrelated vulnerability."""
    location = getattr(finding, "location", None)
    if location is None or record.get("sink") != {"file": location.file, "line": location.line}:
        return False
    return record.get("rule_id") == getattr(finding, "rule_id", None) or FLOW_RULE_CWES.get(
        record.get("rule_id")
    ) == getattr(finding, "cwe", None)


def has_confirming_evidence(finding: Any, source_path: Path | None = None) -> bool:
    metadata = getattr(finding, "metadata", None) or {}
    if (
        not isinstance(metadata, dict)
        or metadata.get("evidence_schema_version") != EVIDENCE_SCHEMA_VERSION
        or metadata.get("requires_revalidation") is True
    ):
        return False
    records = metadata.get("verified_evidence", [])
    return isinstance(records, list) and any(
        is_validated_flow_evidence(record, source_path) and flow_matches_finding(record, finding)
        for record in records
    )


def has_exclusion_evidence(finding: Any) -> bool:
    """No sound automatic negative verifier is implemented in this patch."""
    return False


def invalidate_legacy_verdict(finding: Any, source_path: Path | None = None) -> None:
    """Downgrade unverified AUTO verdicts on checkpoint restore, retaining audit.

    This operates on engine Finding objects, not human review database records.
    """
    metadata = finding.metadata
    positive = has_confirming_evidence(finding, source_path)
    verdict = str(getattr(finding, "exploitability", "") or "").lower()
    final = str(getattr(finding, "final_status", "") or "").lower()
    unsafe_positive = (
        verdict in {"exploitable", "confirmed"} or final in {"exploitable", "confirmed"}
    ) and not positive
    unsafe_negative = verdict in {"not_exploitable", "safe"} or final in {
        "not_exploitable",
        "safe",
        "false_positive",
    }
    stale_flag = bool(metadata.get("dataflow_backed")) and not positive
    # Revoke stale records independently of the prior verdict/compatibility
    # flag; otherwise a rootless consumer could later resurrect their proof.
    stale_records = bool(metadata.get("verified_evidence")) and not positive
    if unsafe_positive or unsafe_negative or stale_flag or stale_records:
        metadata.setdefault(
            "legacy_evidence_verdict",
            {
                "exploitability": finding.exploitability,
                "final_status": finding.final_status,
                "report_status": finding.report_status,
                "dataflow_backed": metadata.get("dataflow_backed"),
                "evidence_schema_version": metadata.get("evidence_schema_version"),
            },
        )
        metadata["requires_revalidation"] = True
        metadata["dataflow_backed"] = False
        finding.exploitability = "needs_review"
        finding.final_status = "conditional"
        finding.report_status = "conditional"
        # Historical path/sanitizer prose is retained as an audit artifact, not proof.
        if finding.taint_analysis:
            metadata.setdefault("legacy_taint_analysis", finding.taint_analysis)
            finding.taint_analysis = None
    metadata["evidence_schema_version"] = EVIDENCE_SCHEMA_VERSION
