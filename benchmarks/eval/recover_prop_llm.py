#!/usr/bin/env python3
"""reposvul prop-llm 全量跑（MERO-12：LLM agent 扫描 + 对抗式辩论，复用 recover_prop 骨架）。

按 issue 的断点恢复口径：扫描命名确定性（benchmark-reposvul-<CVE>-prop /
-post-prop），已完成的扫描直接从 DB 取 findings 重建评分行，只补缺扫，
最后用 run_benchmark._summarize_reposvul 写出 prop_reposvul/report.json。

幂等：重复运行只会重扫仍缺失的扫描。用法（仓库根目录）：
  DEEPVULN_URL=http://127.0.0.1:8000 DEEPVULN_USER=admin DEEPVULN_PASS=... \
    .venv/bin/python benchmarks/eval/recover_prop.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

BENCH_EVAL = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_EVAL))

import run_benchmark as rb  # noqa: E402

TAG = "prop-llm"
ENGINES = ["semgrep", "ast", "codeql", "agent"]
CONFIG = {"semgrep_rule_gating": False, "applicability_gate": False, "adversarial": True}
POLL_TIMEOUT = 7200
OUT_DIR = rb.RESULTS_DIR / f"{TAG}_reposvul"


def db_prop_scans() -> dict[str, tuple[int, str]]:
    """已完成/失败扫描里，每个 prop 扫描名取最新一条 {name: (id, status)}。"""
    sql = (
        "SELECT id, status, name FROM scans "
        "WHERE name LIKE 'benchmark-reposvul-%';"
    )
    out = subprocess.run(
        ["docker", "exec", "deepvuln-pg", "psql", "-U", "deepvuln", "-d",
         "deepvuln", "-tAc", sql],
        capture_output=True, text=True, check=True,
    ).stdout
    scans: dict[str, tuple[int, str]] = {}
    for line in out.strip().splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        sid, status, name = int(parts[0]), parts[1], parts[2]
        if name not in scans or sid > scans[name][0]:
            scans[name] = (sid, status)
    return scans


def reuse_or_scan(api, scans, stage_path, name):
    """completed 的直接复用（DB 里取），否则（缺失/卡 running/failed 重扫）新提交。"""
    hit = scans.get(name)
    if hit and hit[1] == "completed":
        print(f"  [reuse] {name} -> scan {hit[0]}")
        return {"id": hit[0], "status": hit[1]}
    if hit:
        print(f"  [rescan] {name}: 已有 scan {hit[0]} 状态 {hit[1]}，不可复用")
    return rb.create_and_run_scan(api, stage_path, name, ENGINES, CONFIG, POLL_TIMEOUT)


def main() -> int:
    man = json.loads(rb.REPOSVUL_MANIFEST_PATH.read_text(encoding="utf-8"))
    cases = man["cases"]
    print(f"[recover] 载入 {len(cases)} 例（manifest 池 {man['selected']}，可配对 {man['pairable_count']}）...")

    import make_reposvul_subset as rsv
    records = rsv.load_records_for(
        {c["cve_id"] for c in cases}, set(man.get("languages") or [])
    )

    api = rb.ApiClient("http://127.0.0.1:8000")
    scans = db_prop_scans()
    print(f"[recover] DB 中已有 prop 扫描名 {len(scans)} 个")

    rows = []
    for case in cases:
        cve = case["cve_id"]
        rec = records.get(cve)
        if rec is None:
            rows.append({"cve_id": cve, "error": "record-not-found"})
            continue

        stage = rb._stage_reposvul_case(case, rec)
        row: dict = {
            "cve_id": cve,
            "cwe": case["cwe"],
            "language": case["language"],
            "project": case["project"],
            "vuln_files": [f["file"] for f in case["vuln_files"]],
            "scans": {},
        }
        if stage is None:
            row["error"] = "stage-failed"
            rows.append(row)
            continue
        row["post_staged"] = stage["post"] is not None
        fam = rb._cwe_family_tokens(case.get("cwe_num"))
        row["type_open"] = fam is None

        snap = reuse_or_scan(api, scans, stage["pre"], f"benchmark-reposvul-{cve}-{TAG}")
        pre_findings = rb.fetch_findings(api, snap["id"])
        row["scans"]["pre"] = {
            "id": snap.get("id"),
            "status": snap.get("status"),
            "findings": len(pre_findings),
        }
        tp, dup, fp_cross, fp_context, func_hit = rb._match_reposvul_findings(
            pre_findings, case, rec, fam
        )
        row.update({
            "tp": bool(tp),
            "tp_findings": len(tp),
            "dup_findings": len(dup),
            "fp_cross": len(fp_cross),
            "fp_context": len(fp_context),
            "function_hit": bool(func_hit) if tp else None,
            "tp_detail": [
                {"file": t[0], "vuln_type": t[1].get("vuln_type"), "engine": t[1].get("engine")}
                for t in tp
            ],
        })

        if stage["post"] is not None:
            snap2 = reuse_or_scan(
                api, scans, stage["post"], f"benchmark-reposvul-{cve}-post-{TAG}"
            )
            post_findings = rb.fetch_findings(api, snap2["id"])
            row["scans"]["post"] = {
                "id": snap2.get("id"),
                "status": snap2.get("status"),
                "findings": len(post_findings),
            }
            safe_strong, safe_soft = rb._match_reposvul_post(post_findings, case, fam)
            row.update({
                "safe_fp_strong": len(safe_strong),
                "safe_fp_soft": len(safe_soft),
                "safe_fp_detail": [
                    {"file": f[0], "vuln_type": f[1].get("vuln_type")} for f in safe_strong
                ],
            })
        rows.append(row)

    result = rb._summarize_reposvul(rows, man, cases)
    o, pw = result["overall"], result["pairwise"]
    print(f"\n[reposvul 结果] 案例 {o['cases']}  TP={o['tp']} FN={o['fn']}  Recall={o['recall']}")
    print(
        f"  finding 级: TP={o['finding_tp']} 跨族FP={o['fp_cross']} 上下文FP={o['fp_context']}"
        f"  P(strict)={o['precision_strict']} P(去上下文)={o['precision_no_context']}"
    )
    if pw["pairable"]:
        print(
            f"  pairwise: 通过 {pw['passed']}/{pw['pairable']}（accuracy={pw['accuracy']}，"
            f"修复后仍报同族={pw['safe_fp_strong_cases']} 例）"
        )
    print(
        f"  函数级行命中: {result['function_hit']['of_tp_cases']}/{result['function_hit']['tp_cases']}"
        f"  分语言: {result['by_language']}"
    )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "report.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[report] 已写出 {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
