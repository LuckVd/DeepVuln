"""Unified candidate output contract (MERO-22 阶段 1).

Every agent candidate (finding or suspicious item) must identify a
**mechanism** (structured CWE / rule id), a **location** (file + line), cite
its **code**, and describe the **attack preconditions** — the contract the
benchmark's type-family matching consumes. The historical failure mode:
``suspicious_code`` conversion defaulted missing fields to generic values
(``[Suspicious] Suspicious code pattern detected``, empty CWE), producing
placeholder findings that could never match a type family and silently
masked real output-contract defects.

Policy here is two-tiered:

- **Invalid** (missing identification essentials, or a generic placeholder
  where a mechanism should be): the candidate is *never* converted to a
  Finding. The raw payload is preserved in the engine's process ledger and
  the session gets one re-ask to complete the fields ("解析失败保留原输出、
  可补问一次").
- **Complete but thin** (identification fine, some evidence fields absent):
  converted, with the missing fields listed in ``metadata.evidence_missing``
  so downstream FN attribution can tell "weak evidence" from "no candidate".
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Mechanism → structured CWE
# ---------------------------------------------------------------------------

#: snake_case mechanism (the submit_findings ``type`` field) → CWE id.
#: Extends the scoring-side family normalization: the engine should *emit*
#: structured types instead of relying on the scorer's alias table.
CWE_BY_TYPE: dict[str, str] = {
    "sql_injection": "CWE-89",
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "cross_site_scripting": "CWE-79",
    "command_injection": "CWE-78",
    "os_command_injection": "CWE-78",
    "path_traversal": "CWE-22",
    "path_injection": "CWE-22",
    "directory_traversal": "CWE-22",
    "path_manipulation": "CWE-22",
    "ssrf": "CWE-918",
    "open_redirect": "CWE-601",
    "deserialization": "CWE-502",
    "insecure_deserialization": "CWE-502",
    "crypto_misuse": "CWE-327",
    "weak_crypto": "CWE-327",
    "hardcoded_credentials": "CWE-798",
    "hardcoded_password": "CWE-798",
    "auth_bypass": "CWE-287",
    "improper_authentication": "CWE-287",
    "authn_bypass": "CWE-287",
    "idor": "CWE-639",
    "authz_idor": "CWE-639",
    "broken_access_control": "CWE-862",
    "missing_authorization": "CWE-862",
    "privilege_escalation": "CWE-269",
    "info_disclosure": "CWE-200",
    "information_disclosure": "CWE-200",
    "information_exposure": "CWE-200",
    "xxe": "CWE-611",
    "xml_external_entity": "CWE-611",
    "csrf": "CWE-352",
    "file_upload": "CWE-434",
    "unrestricted_file_upload": "CWE-434",
    "code_injection": "CWE-94",
    "expression_injection": "CWE-917",
    "log_injection": "CWE-117",
    "log_forging": "CWE-117",
    "sensitive_data_exposure": "CWE-200",
    "insecure_random": "CWE-330",
    "weak_password_hash": "CWE-916",
    "ssl_verification_disabled": "CWE-295",
    "certificate_verification_disabled": "CWE-295",
    "race_condition": "CWE-362",
    "use_after_free": "CWE-416",
    "buffer_overflow": "CWE-120",
    "out_of_bounds_read": "CWE-125",
    "out_of_bounds_write": "CWE-787",
    "integer_overflow": "CWE-190",
    "format_string": "CWE-134",
    "ldap_injection": "CWE-90",
    "xpath_injection": "CWE-643",
    "template_injection": "CWE-1336",
    "ssti": "CWE-1336",
    "prototype_pollution": "CWE-1321",
    "mass_assignment": "CWE-915",
    "open_proxy": "CWE-441",
    "zip_slip": "CWE-22",
    "arbitrary_file_write": "CWE-22",
    "arbitrary_file_read": "CWE-22",
}

_CWE_RE = re.compile(r"^\s*(?:CWE[-_ ]?)?(\d{1,4})\s*$", re.IGNORECASE)

#: Titles that carry no mechanism information — the historical placeholder.
GENERIC_TITLES: frozenset[str] = frozenset(
    {
        "suspicious code pattern detected",
        "suspicious code",
        "suspicious",
        "security issue",
        "possible vulnerability",
        "potential vulnerability",
        "vulnerability detected",
        "issue detected",
        "code smell",
    }
)


def normalize_cwe(raw: object) -> str | None:
    """Normalize a CWE field to ``CWE-<digits>``; None when unparseable."""
    if raw is None:
        return None
    m = _CWE_RE.match(str(raw))
    if not m:
        return None
    return f"CWE-{m.group(1)}"


def cwe_for_type(vuln_type: object) -> str | None:
    """Structured CWE for a mechanism token; None when unrecognized."""
    if not vuln_type:
        return None
    return CWE_BY_TYPE.get(str(vuln_type).strip().lower())


def is_generic_title(title: object) -> bool:
    """True when a title is one of the known placeholders (case/punct-insensitive).

    Also catches the composed historical form — the conversion layer prefixed
    ``[Suspicious] `` onto a defaulted ``why_suspicious`` — by ignoring the
    standalone marker word "suspicious" when it is all the prefix contributes.
    """
    if not title:
        return True
    raw = str(title)
    cleaned = _collapse(raw)
    if not cleaned or cleaned in GENERIC_TITLES:
        return True
    stripped = _collapse(re.sub(r"\bsuspicious\b", " ", raw, flags=re.IGNORECASE))
    return stripped in ("", "code pattern detected")


def _collapse(text: str) -> str:
    return re.sub(r"[\s_\-\[\]()#:.!,]+", " ", text).strip().lower()


# ---------------------------------------------------------------------------
# Candidate validation
# ---------------------------------------------------------------------------

#: Fields whose absence makes a candidate impossible to identify/verify.
#: - file + line: location
#: - mechanism: ``type`` (or a non-generic ``title`` carrying it)
#: - cited code: ``code_snippet``
ESSENTIAL_FIELDS: tuple[str, ...] = ("file", "type", "line", "code_snippet")

#: Evidence/precondition fields — absence is recorded, not fatal.
EVIDENCE_FIELDS: tuple[str, ...] = (
    "description",
    "dataflow",
    "exploitation_conditions",
    "attack_surface",
)


def validate_candidate(
    item: dict, strict: bool = False
) -> tuple[bool, list[str], list[str]]:
    """Validate one candidate dict against the contract.

    Returns ``(valid, missing_essential, missing_evidence)``. A candidate is
    valid when every essential field is present and meaningful (non-empty;
    ``type`` may be replaced by a non-generic ``title`` mentioning a known
    mechanism; ``line`` must be a positive int-like value; ``file`` a
    non-empty string).

    ``strict=True`` (suspicious_code items — the historical placeholder
    source) additionally makes ``code_snippet`` essential. Standard finding
    items only record a missing snippet as an evidence gap, so a TP with
    correct file/type/line is not silently dropped for a thin citation.
    """
    if not isinstance(item, dict):
        return False, ["not_an_object"], list(EVIDENCE_FIELDS)

    missing: list[str] = []

    file_val = item.get("file") or item.get("location")
    if not isinstance(file_val, str) or not file_val.strip():
        missing.append("file")

    vuln_type = item.get("type") or item.get("vuln_type") or item.get(
        "potential_vulnerability"
    )
    has_type = isinstance(vuln_type, str) and vuln_type.strip() and str(
        vuln_type
    ).strip().lower() not in ("suspicious", "unknown", "none", "")
    if not has_type and item.get("title") and not is_generic_title(item.get("title")):
        # A specific title without a type token: identification is possible
        # (rule_id falls back to a slug of the title), so don't reject.
        has_type = True
    if not has_type:
        missing.append("type")

    line = item.get("line")
    line_ok = False
    if isinstance(line, bool):
        line_ok = False
    elif isinstance(line, int):
        line_ok = line > 0
    elif isinstance(line, str) and line.strip().isdigit():
        line_ok = int(line.strip()) > 0
    else:
        # "file.py:45" style location strings carry the line too.
        loc = str(item.get("location") or "")
        if ":" in loc and loc.rsplit(":", 1)[1].strip().isdigit():
            line_ok = True
    if not line_ok:
        missing.append("line")

    snippet = item.get("code_snippet") or item.get("code") or item.get("snippet")
    has_snippet = isinstance(snippet, str) and bool(snippet.strip())
    if strict and not has_snippet:
        missing.append("code_snippet")

    missing_evidence = [
        f for f in EVIDENCE_FIELDS
        if not (isinstance(item.get(f), str) and item.get(f).strip())
        and not isinstance(item.get(f), (int, float, bool))
    ]
    if not has_snippet:
        missing_evidence.append("code_snippet")

    return (not missing), missing, missing_evidence
