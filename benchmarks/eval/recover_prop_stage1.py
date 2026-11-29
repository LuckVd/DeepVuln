#!/usr/bin/env python3
"""MERO-22 阶段 1 探针：12 例诊断集 + TP 回归集重跑（scoring-v2.0 口径）。

- 诊断集（12）：9 例零产出 + CVE-2021-20180 / CVE-2019-11780（Suspicious 占位）
  + CVE-2022-31194（Path Injection 词表缺口）。
- TP 回归集：case-audit.csv 中 prop-llm 轮 v2_class ∈ {tp_type, tp_file_only}
  的全部案例（15+8=23，覆盖任务书的 20 例清单口径）。
- 扫描命名确定性：benchmark-reposvul-<CVE>-prop-stage1（幂等：已完成直接复用，
  只补缺扫）。只跑 pre（诊断与 TP 回归都是 pre 侧指标，不需要 post 扫描）。
- 评分：scoring_v2.classify_pre（与 baseline-v2.json 同协议）。
- 过程台账：从 scan_events 抽取 agent_file_discovery / agent_session_ledger /
  agent_analysis_complete / engine_execution.details，逐例存
  benchmarks/results/prop-stage1_reposvul/ledger/<CVE>.json。

用法（仓库根目录）：
  DEEPVULN_URL=http://127.0.0.1:8000 DEEPVULN_USER=admin DEEPVULN_PASS=... \
    .venv/bin/python benchmarks/eval/recover_prop_stage1.py [--limit N] [--only CVE1,CVE2]
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BENCH_EVAL = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_EVAL))

import run_benchmark as rb  # noqa: E402
import scoring_v2 as s2  # noqa: E402

TAG = "prop-stage1"
ENGINES = ["semgrep", "ast", "codeql", "agent"]
CONFIG = {"semgrep_rule_gating": False, "applicability_gate": False, "adversarial": True}
POLL_TIMEOUT = 9000
OUT_DIR = rb.RESULTS_DIR / f"{TAG}_reposvul"
LEDGER_DIR = OUT_DIR / "ledger"
CASE_AUDIT = rb.RESULTS_DIR / "calibration" / "case-audit.csv"
PARALLEL = int(os.environ.get("STAGE1_PARALLEL", "2"))  # celery worker concurrency

DIAGNOSTIC_12 = [
    "CVE-2017-2609", "CVE-2021-41223", "CVE-2022-35988", "CVE-2021-43818",
    "CVE-2022-35969", "CVE-2023-26475", "CVE-2023-25663", "CVE-2021-3632",
    "CVE-2023-36053", "CVE-2021-20180", "CVE-2019-11780", "CVE-2022-31194",
]

PG_CMD = ["docker", "exec", "deepvuln-pg", "psql", "-U", "deepvuln", "-d",
          "deepvuln", "-tAc"]


def tp_regression_cases() -> list[str]:
    """prop-llm 轮 scoring-v2.0 口径的 TP 案例清单（tp_type + tp_file_only）。"""
    with open(CASE_AUDIT, encoding="utf-8-sig") as fh:
        rows = csv.DictReader(fh)
        return sorted(
            r["cve_id"] for r in rows
            if r["round"] == "prop-llm" and r["v2_class"] in ("tp_type", "tp_file_only")
        )


def db_stage1_scans() -> dict[str, tuple[int, str]]:
    out = subprocess.run(
        PG_CMD + [f"SELECT id, status, name FROM scans "
                  f"WHERE name LIKE 'benchmark-reposvul-%-{TAG}';"],
        capture_output=True, text=True, check=True,
    ).stdout
    scans: dict[str, tuple[int, str]] = {}
    for line in out.strip().splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        sid, status, name = int(parts[0]), parts[1], parts[2]
        cve = name.removeprefix("benchmark-reposvul-").removesuffix(f"-{TAG}")
        if cve not in scans or sid > scans[cve][0]:
            scans[cve] = (sid, status)
    return scans


def extract_ledger(scan_id: int) -> dict:
    """Pull the process-ledger events for one scan from scan_events."""
    sql = (
        "SELECT event_type, details FROM scan_events "
        f"WHERE scan_id = {scan_id} AND event_type IN "
        "('agent_file_discovery', 'agent_session_ledger', "
        "'agent_analysis_complete', 'agent_parse_failure') "
        "ORDER BY id;"
    )
    out = subprocess.run(PG_CMD + [sql], capture_output=True, text=True).stdout
    events = []
    for line in out.strip().splitlines():
        parts = line.split("|", 1)
        if len(parts) == 2:
            try:
                details = json.loads(parts[1])
            except json.JSONDecodeError:
                details = {"raw": parts[1][:2000]}
            events.append({"event_type": parts[0], "details": details})
    return {"scan_id": scan_id, "events": events}


def summarize_ledger(ledger: dict) -> dict:
    """Compact verdict-ready summary: scope + stop reasons + coverage."""
    cov: dict = {}
    chunked: list[dict] = []
    filtered: list[dict] = []
    sessions = []
    tokens = 0
    for ev in ledger.get("events", []):
        d = ev["details"]
        if ev["event_type"] == "agent_file_discovery":
            filtered = d.get("filtered") or []
            for c in d.get("chunked") or []:
                chunked.append({"path": c.get("path"), "size": c.get("size"),
                                "chunks": c.get("chunks")})
        elif ev["event_type"] == "agent_analysis_complete":
            cov = {
                k: d.get(k) for k in
                ("files_queued", "files_filtered", "files_chunk_planned",
                 "uncovered_chunks", "coverage_gaps")
            }
        elif ev["event_type"] == "agent_session_ledger":
            l = d.get("ledger") or {}
            tokens += int(l.get("tokens") or 0)
            sessions.append({
                "task": l.get("task_id"),
                "stop_reason": l.get("stop_reason"),
                "tokens": l.get("tokens"),
                "llm_calls": l.get("llm_calls"),
                "findings": l.get("findings"),
                "invalid": len(l.get("invalid_candidates") or []),
                "files": l.get("files"),
                "chunk_coverage": l.get("chunk_coverage") or {},
            })
    return {
        "coverage_summary": cov,
        "agent_tokens": tokens,
        "chunked_files": chunked,
        "filtered_files": filtered,
        "sessions": sessions,
    }


def run_case(api, scans, case, rec, stage_dir) -> dict:
    cve = case["cve_id"]
    name = f"benchmark-reposvul-{cve}-{TAG}"
    row: dict = {"cve_id": cve, "cwe": case["cwe"], "language": case["language"]}
    hit = scans.get(cve)
    if hit and hit[1] == "completed":
        snap = {"id": hit[0], "status": hit[1]}
    else:
        if hit:
            print(f"  [{cve}] 已有 scan {hit[0]} 状态 {hit[1]}，重扫")
        snap = rb.create_and_run_scan(api, stage_dir, name, ENGINES, CONFIG, POLL_TIMEOUT)
    findings = rb.fetch_findings(api, snap["id"])
    fam = s2.case_family(case.get("cwe_num"))
    verdict = s2.classify_pre(findings, case, rec)
    ledger = extract_ledger(snap["id"])
    LEDGER_DIR.mkdir(parents=True, exist_ok=True)
    (LEDGER_DIR / f"{cve}.json").write_text(
        json.dumps(ledger, indent=1, ensure_ascii=False), encoding="utf-8")
    row.update({
        "scan_id": snap["id"],
        "status": snap.get("status"),
        "findings_total": len(findings),
        "family": fam,
        "v2_class": verdict.cls,
        "tp_alerts": [a.label for a in verdict.tp_alerts],
        "file_only_alerts": [a.label for a in verdict.file_only_alerts],
        "function_hit": verdict.func_hit,
        "ledger_summary": summarize_ledger(ledger),
    })
    return row


def main() -> int:
    import argparse

    global TAG, OUT_DIR, LEDGER_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", type=str, default="")
    ap.add_argument("--tag", type=str, default="")
    args = ap.parse_args()
    if args.tag:
        TAG = args.tag
        OUT_DIR = rb.RESULTS_DIR / f"{TAG}_reposvul"
        LEDGER_DIR = OUT_DIR / "ledger"

    wanted = set(DIAGNOSTIC_12) | set(tp_regression_cases())
    if args.only:
        wanted = {c.strip() for c in args.only.split(",") if c.strip()}
    man = json.loads(rb.REPOSVUL_MANIFEST_PATH.read_text(encoding="utf-8"))
    cases = [c for c in man["cases"] if c["cve_id"] in wanted]
    if args.limit:
        cases = cases[: args.limit]
    print(f"[stage1] 目标 {len(cases)} 例（诊断 {len(DIAGNOSTIC_12)} + TP 回归集）")

    import make_reposvul_subset as rsv
    records = rsv.load_records_for({c["cve_id"] for c in cases}, set())

    api = rb.ApiClient("http://127.0.0.1:8000")
    scans = db_stage1_scans()
    print(f"[stage1] DB 已有 prop-stage1 扫描 {len(scans)} 个")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows: dict[str, dict] = {}
    lock = threading.Lock()

    staged: dict[str, dict] = {}
    for case in cases:
        cve = case["cve_id"]
        rec = records.get(cve)
        stage = rb._stage_reposvul_case(case, rec) if rec else None
        staged[cve] = {"case": case, "rec": rec, "stage": stage}

    def _work(cve: str):
        info = staged[cve]
        if not info["rec"] or info["stage"] is None:
            return cve, {"cve_id": cve, "error": "stage-failed-or-record-missing"}
        row = run_case(api, scans, info["case"], info["rec"], info["stage"]["pre"])
        with lock:
            done = len(rows) + 1
            print(f"  [{done}/{len(cases)}] {cve}: {row.get('v2_class')} "
                  f"(findings={row.get('findings_total')}, "
                  f"tokens={row.get('ledger_summary', {}).get('agent_tokens')})")
        return cve, row

    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        futures = [pool.submit(_work, c["cve_id"]) for c in cases]
        for fut in as_completed(futures):
            try:
                cve, row = fut.result()
                rows[cve] = row
            except Exception as exc:  # noqa: BLE001 — 逐例失败不拖垮整体
                print(f"  [case-failed] {exc}")

    # ---- 汇总（scoring-v2.0 口径） ----
    diag_rows = [rows[c] for c in DIAGNOSTIC_12 if c in rows]
    tp_rows = [rows[c] for c in rows if c not in DIAGNOSTIC_12]
    report = {
        "protocol": "scoring-v2.0",
        "tag": TAG,
        "purpose": "MERO-22 阶段1 探针（诊断集归因 + TP 回归，不用于总体召回宣称）",
        "diagnostic_12": diag_rows,
        "tp_regression": tp_rows,
        "summary": {
            "diagnostic": {
                "n": len(diag_rows),
                "classes": {},
                "chunk_covered_files": [],
                "with_ledger": sum(
                    1 for r in diag_rows if r.get("ledger_summary", {}).get("sessions")
                ),
            },
            "tp_regression": {
                "n": len(tp_rows),
                "tp_type_kept": sum(1 for r in tp_rows if r.get("v2_class") == "tp_type"),
                "tp_any_kept": sum(
                    1 for r in tp_rows
                    if r.get("v2_class") in ("tp_type", "tp_file_only")
                ),
                "regressed": [
                    r["cve_id"] for r in tp_rows
                    if r.get("v2_class") not in ("tp_type", "tp_file_only")
                ],
            },
        },
    }
    for r in diag_rows:
        cls = r.get("v2_class")
        report["summary"]["diagnostic"]["classes"][cls] = \
            report["summary"]["diagnostic"]["classes"].get(cls, 0) + 1
        for cf in r.get("ledger_summary", {}).get("chunked_files") or []:
            report["summary"]["diagnostic"]["chunk_covered_files"].append(
                {"cve": r["cve_id"], **cf}
            )

    out = OUT_DIR / "report.json"
    out.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    s = report["summary"]
    print(f"\n[诊断集] {s['diagnostic']['n']} 例: {s['diagnostic']['classes']}")
    print(f"  台账可用: {s['diagnostic']['with_ledger']}/{s['diagnostic']['n']}")
    print(f"  分块覆盖: {s['diagnostic']['chunk_covered_files']}")
    print(f"[TP 回归] {s['tp_regression']['n']} 例: "
          f"tp_type 保持 {s['tp_regression']['tp_type_kept']}, "
          f"任一 TP 保持 {s['tp_regression']['tp_any_kept']}, "
          f"退步 {len(s['tp_regression']['regressed'])}: "
          f"{s['tp_regression']['regressed']}")
    print(f"[report] {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
