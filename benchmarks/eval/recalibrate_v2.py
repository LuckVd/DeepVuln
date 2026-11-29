#!/usr/bin/env python3
"""MERO-20 阶段 0：冻结两轮实验证据并用 scoring-v2.0 统一口径重算（纯离线，无 LLM 调用）。

子命令：
  freeze    从 PG（deepvuln-pg，只读）导出两轮全部扫描/findings/阶段台账/LLM 配置
            （凭据脱敏），连同原始报告、manifest、源码快照（含未提交修改哈希）
            一起冻结到 benchmarks/results/calibration/frozen/。
  evaluate  基于冻结数据用 scoring_v2 重算 prop / prop-llm 两轮，输出
            baseline-v2.json（统一口径对比 + 计分修正标注）与 case-audit.csv
            （50 例 × 2 轮逐例审计），并核对 scan/token 台账与 44 对 post 引用。

用法（仓库根目录）：
  .venv/bin/python benchmarks/eval/recalibrate_v2.py freeze
  .venv/bin/python benchmarks/eval/recalibrate_v2.py evaluate
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

BENCH_EVAL = Path(__file__).resolve().parent
BENCH_ROOT = BENCH_EVAL.parent
sys.path.insert(0, str(BENCH_EVAL))

import scoring_v2 as s2  # noqa: E402

CALIB_DIR = BENCH_ROOT / "results" / "calibration"
FROZEN_DIR = CALIB_DIR / "frozen"
MANIFEST_PATH = BENCH_ROOT / "reposvul_subset_manifest.json"
ORIGINAL_REPORTS = {
    "prop": BENCH_ROOT / "results" / "prop_reposvul" / "report.json",
    "prop-llm": BENCH_ROOT / "results" / "prop-llm_reposvul" / "report.json",
}
ROUND_NAMES = {"prop": "baseline(无LLM)", "prop-llm": "LLM轮"}

PG_CONTAINER = "deepvuln-pg"
PG_CMD = ["docker", "exec", PG_CONTAINER, "psql", "-U", "deepvuln", "-d", "deepvuln", "-tAc"]

SCAN_NAME_RE = r"^benchmark-reposvul-.*(-prop|-post-prop|-prop-llm|-post-prop-llm)$"
SECRET_KEY_RE = re.compile(r"api[-_]?key|secret|password|passwd|credential|private[-_]?key", re.I)

# v1 审计锚点（来自 MERO-12 复核：新增 14、退步 1、post 同族 15）
V1_REGRESSED = {"CVE-2017-2609"}


# --------------------------------------------------------------------------- 工具函数
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def redact(obj):
    """递归脱敏：键名命中 SECRET_KEY_RE 的值替换为长度标记。"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SECRET_KEY_RE.search(str(k)):
                out[k] = f"***REDACTED(len={len(str(v))})" if v is not None else None
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def pg_json(sql: str):
    """PG 只读查询，返回 JSON（json_agg 单值）。"""
    r = subprocess.run(PG_CMD + [sql], capture_output=True, text=True, check=True)
    out = r.stdout.strip()
    return json.loads(out) if out and out != "null" else None


def die(msg: str) -> int:
    print(f"[freeze/evaluate 失败] {msg}", file=sys.stderr)
    return 1


# --------------------------------------------------------------------------- freeze
def freeze() -> int:
    if FROZEN_DIR.exists():
        return die(f"{FROZEN_DIR} 已存在：冻结产物只写一次，不覆盖（如需重冻结请人工移走旧目录）")
    FROZEN_DIR.mkdir(parents=True)
    missing: list[str] = []

    # 1) 扫描台账（两轮全部行，含重试/僵尸行；不修改 DB 任何行）
    scans = pg_json(
        "SELECT coalesce(json_agg(t), 'null'::json) FROM ("
        " SELECT id, name, status, scan_type, config, source_path, current_phase,"
        " total_files, files_scanned, files_with_findings, engines_total, engines_completed,"
        " failed_engines, tokens_used, tokens_budget, llm_requests_count, findings_count,"
        " token_usage, error_message, created_at, started_at, completed_at"
        f" FROM scans WHERE name ~ '{SCAN_NAME_RE}' ORDER BY id) t;"
    )
    if not scans:
        return die("PG 中未找到 prop/prop-llm 扫描（容器是否在跑？）")
    redacted_scans = [dict(s, config=redact(s.get("config")), token_usage=redact(s.get("token_usage"))) for s in scans]
    (FROZEN_DIR / "scans.json").write_text(json.dumps(redacted_scans, indent=1, ensure_ascii=False), encoding="utf-8")

    scan_ids = [s["id"] for s in scans]
    id_list = ",".join(map(str, scan_ids))

    # 2) findings（含 metadata：adjudication / adversarial_verification / exploitability）
    findings = pg_json(
        "SELECT coalesce(json_agg(t), 'null'::json) FROM ("
        " SELECT id, scan_id, vuln_type, severity, confidence, file_path, line_start, line_end,"
        " function_name, title, description, evidence, status, engine, metadata"
        f" FROM findings WHERE scan_id IN ({id_list}) ORDER BY scan_id, id) t;"
    )
    findings = redact(findings) or []
    (FROZEN_DIR / "findings.json").write_text(json.dumps(findings, indent=1, ensure_ascii=False), encoding="utf-8")

    # 3) 阶段台账（每扫描的 phase 时长/tokens）
    phases = pg_json(
        "SELECT coalesce(json_agg(t), 'null'::json) FROM ("
        " SELECT scan_id, phase_name, engine_name, status, files_processed, findings_found,"
        " tokens_used, started_at, completed_at, duration_seconds, error_message"
        f" FROM scan_phases WHERE scan_id IN ({id_list}) ORDER BY scan_id, id) t;"
    )
    (FROZEN_DIR / "scan_phases.json").write_text(json.dumps(phases or [], indent=1, ensure_ascii=False), encoding="utf-8")

    # 4) LLM 配置（凭据脱敏）
    llm_cfg = pg_json(
        "SELECT coalesce(json_agg(t), 'null'::json) FROM ("
        " SELECT id, name, provider, api_key, base_url, model, temperature, max_tokens,"
        " timeout, config_type, is_default, created_at FROM llm_configs) t;"
    )
    llm_cfg = redact(llm_cfg) or []
    (FROZEN_DIR / "llm_configs_masked.json").write_text(json.dumps(llm_cfg, indent=1, ensure_ascii=False), encoding="utf-8")

    # 5) 原始报告与 manifest（拷贝 + 哈希）
    hashes = {}
    for rnd, path in ORIGINAL_REPORTS.items():
        if not path.exists():
            missing.append(f"原始报告缺失: {path}")
            continue
        dst = FROZEN_DIR / f"original-report-{rnd}.json"
        dst.write_bytes(path.read_bytes())
        hashes[str(dst.relative_to(CALIB_DIR))] = sha256_file(dst)
    if MANIFEST_PATH.exists():
        dst = FROZEN_DIR / "reposvul_subset_manifest.json"
        dst.write_bytes(MANIFEST_PATH.read_bytes())
        hashes[str(dst.relative_to(CALIB_DIR))] = sha256_file(dst)
    else:
        missing.append(f"manifest 缺失: {MANIFEST_PATH}")

    # 6) 源码快照：HEAD + 未提交修改（差异统计 + 全部改动文件的 sha256），不覆盖任何已有工作
    repo_root = Path(subprocess.run(["git", "-C", str(BENCH_ROOT), "rev-parse", "--show-toplevel"],
                                    capture_output=True, text=True, check=True).stdout.strip())
    gitp = ["git", "-C", str(repo_root)]
    head = subprocess.run(gitp + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    branch = subprocess.run(gitp + ["rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    porcelain = subprocess.run(gitp + ["status", "--porcelain"], capture_output=True, text=True, check=True).stdout
    diff_stat = subprocess.run(gitp + ["diff", "--stat"], capture_output=True, text=True, check=True).stdout
    diff_patch = subprocess.run(gitp + ["diff"], capture_output=True, text=True, check=True).stdout
    worktree_files = {}
    for line in porcelain.splitlines():
        if not line.strip():
            continue
        rel = line[3:].strip().strip('"')
        f = repo_root / rel
        if f.is_file():
            try:
                worktree_files[rel] = {"sha256": sha256_bytes(f.read_bytes()), "bytes": f.stat().st_size,
                                       "status": line[:2].strip()}
            except OSError as e:
                missing.append(f"快照读取失败 {rel}: {e}")
    snapshot = {
        "git_head": head,
        "git_branch": branch,
        "porcelain": porcelain,
        "diff_stat": diff_stat,
        "diff_sha256": sha256_bytes(diff_patch.encode()),
        "worktree_files": worktree_files,  # 含全部未提交修改与新增文件的逐文件哈希
        "note": "评分器/规则/引擎代码存在未提交修改；本快照按工作区实际内容哈希冻结，非仅 HEAD。",
    }
    (FROZEN_DIR / "source_snapshot.json").write_text(json.dumps(snapshot, indent=1, ensure_ascii=False), encoding="utf-8")

    # 7) 规则与工具版本
    rules_hashes = {}
    rules_dir = repo_root / "rules"
    if rules_dir.exists():
        for f in sorted(rules_dir.rglob("*")):
            if f.is_file():
                rules_hashes[str(f.relative_to(repo_root))] = sha256_file(f)
    versions = {"python": sys.version.split()[0]}
    for tool, cmd in (("codeql", ["codeql", "version"]), ("semgrep", ["semgrep", "--version"])):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            versions[tool] = (r.stdout or r.stderr).strip().splitlines()[0] if r.returncode == 0 else "unavailable"
        except Exception:
            versions[tool] = "unavailable"

    # 8) 冻结清单（含缺失项记录）
    n_cited = _cited_scan_ids(ORIGINAL_REPORTS)
    manifest = {
        "frozen_at_utc": subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True).stdout.strip(),
        "tool": "benchmarks/eval/recalibrate_v2.py",
        "protocol_version": s2.PROTOCOL_VERSION,
        "pg_container": PG_CONTAINER,
        "pg_readonly": True,
        "scans_rows": len(scans),
        "findings_rows": len(findings),
        "scan_phases_rows": len(phases or []),
        "cited_scan_ids": {rnd: sorted(ids) for rnd, ids in n_cited.items()},
        "cited_scans_missing_from_db": sorted(
            i for ids in n_cited.values() for i in ids if i not in set(scan_ids)
        ),
        "file_sha256": hashes,
        "rules_sha256": rules_hashes,
        "tool_versions": versions,
        "missing_items": missing or [],
        "known_gaps": [
            "scan_files 表对两轮扫描为空：文件级入选/过滤记录缺失，零产出案例的真实过滤原因无法从 DB 还原（阶段1诊断项）。",
            "token 只有扫描级聚合（token_usage/llm_requests_count），无逐次 LLM 调用台账。",
            "费用估算无账单可对账，属未验证。",
            "agent findings 中部分缺失 adjudication/adversarial_verification 元数据（数量见 frozen 数据统计）。",
        ],
    }
    (FROZEN_DIR / "frozen-manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"[freeze] 冻结完成：{len(scans)} 扫描 / {len(findings)} findings / {len(phases or [])} phases → {FROZEN_DIR}")
    for m in missing:
        print(f"[freeze][缺失] {m}")
    return 0


def _cited_scan_ids(reports: dict) -> dict[str, set[int]]:
    cited: dict[str, set[int]] = {}
    for rnd, rep in reports.items():
        if isinstance(rep, (str, Path)):  # 路径形式（freeze 用）
            p = Path(rep)
            if not p.exists():
                continue
            rep = json.loads(p.read_text(encoding="utf-8"))
        ids = set()
        for c in (rep or {}).get("per_case", []):
            for side in (c.get("scans") or {}).values():
                if isinstance(side, dict) and side.get("id") is not None:
                    ids.add(int(side["id"]))
        cited[rnd] = ids
    return cited


# --------------------------------------------------------------------------- evaluate
def _load_frozen():
    if not (FROZEN_DIR / "frozen-manifest.json").exists():
        return None
    scans = json.loads((FROZEN_DIR / "scans.json").read_text(encoding="utf-8"))
    findings = json.loads((FROZEN_DIR / "findings.json").read_text(encoding="utf-8"))
    manifest = json.loads((FROZEN_DIR / "frozen-manifest.json").read_text(encoding="utf-8"))
    by_scan: dict[int, list[dict]] = defaultdict_findings(findings)
    return scans, by_scan, manifest


def defaultdict_findings(findings: list[dict]) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for f in findings:
        out.setdefault(int(f["scan_id"]), []).append(f)
    return out


def _dataset_records(cases: list[dict]):
    """漏洞函数行区间需要的 dataset 记录；缺失时 function-hit 标注不可算。"""
    try:
        import make_reposvul_subset as rsv

        man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        return rsv.load_records_for({c["cve_id"] for c in cases}, set(man.get("languages") or []))
    except Exception as e:  # pragma: no cover - 数据文件缺失时降级
        print(f"[evaluate][警告] dataset 记录不可用（function-hit 不可算）：{e}")
        return {}


def evaluate() -> int:
    loaded = _load_frozen()
    if loaded is None:
        return die("缺少冻结数据，先运行 freeze 子命令")
    scans, findings_by_scan, frozen_manifest = loaded
    scan_by_id = {s["id"]: s for s in scans}
    scan_by_name: dict[str, dict] = {}
    for s in scans:  # 同名多行（重试/僵尸）：completed 优先、取最新 id —— 与 recover 工具一致
        cur = scan_by_name.get(s["name"])
        if cur is None or (s["status"] == "completed" and (cur["status"] != "completed" or s["id"] > cur["id"])):
            scan_by_name[s["name"]] = s

    if not MANIFEST_PATH.exists():
        return die(f"manifest 缺失: {MANIFEST_PATH}")
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    cases = man["cases"]
    records = _dataset_records(cases)

    reports = {}
    for rnd, path in ORIGINAL_REPORTS.items():
        if not path.exists():
            return die(f"原始报告缺失: {path}（evaluate 需要它与冻结数据对账）")
        reports[rnd] = json.loads(path.read_text(encoding="utf-8"))

    # v1 审计锚点集（MERO-12 复核口径），供 CSV audit_flags 使用
    base_v1 = {c["cve_id"]: c for c in reports["prop"]["per_case"]}
    llm_v1 = {c["cve_id"]: c for c in reports["prop-llm"]["per_case"]}
    v1_new = {cve for cve in llm_v1
              if llm_v1[cve].get("tp") and not base_v1.get(cve, {}).get("tp")}
    v1_post15 = {cve for cve in llm_v1 if llm_v1[cve].get("safe_fp_strong")}

    unverified: list[str] = list(frozen_manifest.get("known_gaps", []))
    audit_rows: list[dict] = []
    round_results: dict[str, dict] = {}
    citation_checks: list[str] = []

    for rnd in ("prop", "prop-llm"):
        rep = reports[rnd]
        v1_by_cve = {c["cve_id"]: c for c in rep.get("per_case", [])}
        verdicts, posts = [], {}
        for case in cases:
            cve = case["cve_id"]
            v1 = v1_by_cve.get(cve)
            rec = records.get(cve)

            pre_name, post_name = f"benchmark-reposvul-{cve}-{rnd}", f"benchmark-reposvul-{cve}-post-{rnd}"
            pre_scan, post_scan = scan_by_name.get(pre_name), scan_by_name.get(post_name)
            # 引用一致性：报告引用的 id 必须能解析到 DB 行且状态 completed
            if v1:
                for side, scan in (("pre", pre_scan), ("post", post_scan)):
                    ref = (v1.get("scans") or {}).get(side) or {}
                    rid = ref.get("id")
                    if rid is None:
                        continue
                    row = scan_by_id.get(int(rid))
                    if row is None or row["status"] != "completed":
                        citation_checks.append(f"{rnd}/{cve}/{side}: 引用 id={rid} 不可解析或未完成")
                    elif scan and row["id"] != scan["id"]:
                        citation_checks.append(
                            f"{rnd}/{cve}/{side}: 报告引用 id={rid}，DB 最新完成行 id={scan['id']}（重试残留）")

            pre_findings = findings_by_scan.get(pre_scan["id"], []) if pre_scan else []
            v2p = s2.classify_pre(pre_findings, case, rec)
            verdicts.append(v2p)
            if post_scan:
                posts[cve] = s2.classify_post(findings_by_scan.get(post_scan["id"], []), case)

            audit_rows.append(
                _audit_row(case, rnd, v1, v2p, posts.get(cve), pre_scan, post_scan,
                           v1_new=v1_new, v1_post15=v1_post15)
            )

        round_results[rnd] = {
            "round_label": ROUND_NAMES[rnd],
            "original_report": str(ORIGINAL_REPORTS[rnd].relative_to(BENCH_ROOT)),
            "original_overall": rep.get("overall"),
            "scoring_v2": s2.summarize_round(verdicts, posts, len(cases)),
            "per_case_v2": {v.case_id: v.cls for v in verdicts},
        }

    # ---------------------------------------------------------------- 逐例对比 + 计分修正 vs 能力变化
    comparison = _compare_rounds(reports, round_results, cases)
    audit_lists = _audit_lists(reports, round_results)

    ledger = _ledger(scans, reports)

    baseline_v2 = {
        "protocol": s2.PROTOCOL_VERSION,
        "generated_by": "benchmarks/eval/recalibrate_v2.py evaluate",
        "frozen_manifest": "benchmarks/results/calibration/frozen/frozen-manifest.json",
        "rounds": round_results,
        "comparison": comparison,
        "audit_lists": audit_lists,
        "citation_checks": citation_checks or "全部一致",
        "ledger": ledger,
        "unverified": unverified,
        "f1_note": "按协议不输出 F1（precision 告警级 / recall 案例级，单位不同）。",
    }
    out_json = CALIB_DIR / "baseline-v2.json"
    out_json.write_text(json.dumps(baseline_v2, indent=1, ensure_ascii=False), encoding="utf-8")

    out_csv = CALIB_DIR / "case-audit.csv"
    _write_csv(out_csv, audit_rows)

    print(f"[evaluate] baseline-v2 → {out_json}")
    print(f"[evaluate] case-audit  → {out_csv}（{len(audit_rows)} 行 = 50 例 × 2 轮）")
    for rnd in ("prop", "prop-llm"):
        o = round_results[rnd]["scoring_v2"]
        print(
            f"  {rnd:<9} v2: tp_type={o['case_classes']['tp_type']:>2} file_only={o['case_classes']['tp_file_only']:>2}"
            f"  recall_type={o['recall_case_type']['hit']}/{o['recall_case_type']['total']}"
            f"  P_strict={o['precision_alert_strict']} P_noctx={o['precision_alert_no_context']}"
            f"  pairwise={o['pairwise']['passed']}/{o['pairwise']['pairable']}"
        )
    if citation_checks:
        print(f"[evaluate][引用检查] {len(citation_checks)} 项不一致，见 baseline-v2.json citation_checks")
    return 0


def _audit_row(case, rnd, v1, v2p, post, pre_scan, post_scan, v1_new: set, v1_post15: set) -> dict:
    cwe_num = case.get("cwe_num")
    fam = s2.case_family(cwe_num)
    cve = case["cve_id"]
    flags = []
    if v1 and v1.get("tp") and v2p.cls == "tp_file_only":
        flags.append("scoring_correction:unknown-cwe-tier")
    if v1 and not v1.get("tp") and v2p.cls == "tp_type":
        flags.append("scoring_correction:type-normalization")
    if rnd == "prop-llm" and cve in v1_new:
        flags.append("v1_new_in_llm")
    if cve in V1_REGRESSED:
        flags.append("v1_regressed")
    if rnd == "prop-llm" and cve in v1_post15:
        flags.append("v1_post_same_family")
    # 机制冲突审计：agent 命中漏洞文件、机制族与案例标签族不同 → 保留原标签 + 注释
    conflict_fams = sorted(
        {a.family for a in v2p.fp_cross_alerts if "agent" in a.engines and a.family} -
        ({fam} if fam else set())
    )
    if conflict_fams:
        flags.append(f"mechanism_conflict:agent报{'+'.join(conflict_fams)}，保留原标签{case.get('cwe')}")
    return {
        "cve_id": cve,
        "cwe": case.get("cwe"),
        "cwe_family_v2": fam or "unknown(file-hit-tier)",
        "language": case.get("language"),
        "project": case.get("project"),
        "round": rnd,
        "pre_scan_id": pre_scan["id"] if pre_scan else "",
        "pre_status": pre_scan["status"] if pre_scan else "missing",
        "post_scan_id": post_scan["id"] if post_scan else "",
        "post_status": post_scan["status"] if post_scan else "not-pairable",
        "v1_class": ("tp" if (v1 or {}).get("tp") else "fn") if v1 else "missing",
        "v2_class": v2p.cls,
        "v2_class_note": "",
        "tp_alerts": len(v2p.tp_alerts),
        "tp_labels": ";".join(sorted(a.label for a in v2p.tp_alerts)),
        "file_only_alerts": len(v2p.file_only_alerts),
        "file_only_labels": ";".join(sorted(a.label for a in v2p.file_only_alerts)),
        "untyped_alerts": len(v2p.untyped_alerts),
        "untyped_labels": ";".join(sorted(a.label for a in v2p.untyped_alerts)),
        "fp_cross_alerts": len(v2p.fp_cross_alerts),
        "fp_context_alerts": len(v2p.fp_context_alerts),
        "pre_findings_total": v2p.total_findings,
        "function_hit": v2p.func_hit if v2p.tp_alerts else "",
        "function_hit_file_only_tier": v2p.func_hit_file_only if v2p.file_only_alerts else "",
        "pairable": bool(post),
        "post_same_family_alerts": len(post.same_family_alerts) if post else "",
        "post_same_family_labels": ";".join(sorted(a.label for a in post.same_family_alerts)) if post else "",
        "post_other_family_alerts": len(post.other_family_alerts) if post else "",
        "post_pending_signals": ";".join(sorted(a.label for a in post.pending_signals)) if post else "",
        "pairwise_pass_v2": (
            ("pass" if not post.has_same_family else "fail")
            if post and v2p.cls == "tp_type" else "n/a"
        ),
        "audit_flags": ";".join(flags),
    }


def _compare_rounds(reports, round_results, cases) -> dict:
    """两轮统一口径对比：标明哪些变化纯属计分修正。"""
    base_v2 = round_results["prop"]["per_case_v2"]
    llm_v2 = round_results["prop-llm"]["per_case_v2"]
    base_v1 = {c["cve_id"]: c for c in reports["prop"]["per_case"]}
    llm_v1 = {c["cve_id"]: c for c in reports["prop-llm"]["per_case"]}

    rows = []
    for case in cases:
        cve = case["cve_id"]
        b1, l1 = base_v1.get(cve, {}).get("tp"), llm_v1.get(cve, {}).get("tp")
        b2, l2 = base_v2.get(cve, "missing"), llm_v2.get(cve, "missing")
        entry = {
            "cve_id": cve,
            "cwe": case.get("cwe"),
            "family_v2": s2.case_family(case.get("cwe_num")) or "unknown",
            "v1": {"baseline": "tp" if b1 else "fn", "llm": "tp" if l1 else "fn"},
            "v2": {"baseline": b2, "llm": l2},
        }
        notes = []
        # 只标注真实的层间迁移；fn 细分类变化（如 fn→fn_zero）不是计分修正
        if b1 and b2 == "tp_file_only":
            notes.append("baseline轮计分修正:未知CWE移入file-hit单列")
        elif b1 and str(b2).startswith("fn"):
            notes.append("baseline轮计分修正:降级(异常,需人工复核)")
        elif not b1 and b2 == "tp_type":
            notes.append("baseline轮计分修正:类型归一化恢复")
        if l1 and l2 == "tp_file_only":
            notes.append("llm轮计分修正:未知CWE移入file-hit单列")
        elif l1 and str(l2).startswith("fn"):
            notes.append("llm轮计分修正:降级(异常,需人工复核)")
        elif not l1 and l2 == "tp_type":
            notes.append("llm轮计分修正:类型归一化恢复")
        # 能力变化：同一 v2 口径下两轮的差异
        cap = None
        if b2 != l2:
            if l2 == "tp_type" and b2 != "tp_type":
                cap = "llm轮新增检出"
            elif str(l2).startswith("fn") and b2 == "tp_type":
                cap = "llm轮退步"
            else:
                cap = "llm轮层间差异"
            entry["capability_change_v2"] = cap
        if notes:
            entry["scoring_correction_note"] = ";".join(notes)
        rows.append(entry)

    def _tp(c) -> bool:
        return c == "tp_type"

    reconciliation = {
        "v1_new_count": sum(1 for e in rows if e["v1"]["llm"] == "tp" and e["v1"]["baseline"] == "fn"),
        "v1_new_downgraded_to_file_only": sorted(
            e["cve_id"] for e in rows if e["v1"]["llm"] == "tp" and e["v1"]["baseline"] == "fn"
            and e["v2"]["llm"] == "tp_file_only"),
        "v1_new_still_tp_type": sorted(
            e["cve_id"] for e in rows if e["v1"]["llm"] == "tp" and e["v1"]["baseline"] == "fn"
            and e["v2"]["llm"] == "tp_type"),
        "v1_new_cancelled_by_baseline_scoring_fix": sorted(
            e["cve_id"] for e in rows if e["v1"]["llm"] == "tp" and e["v1"]["baseline"] == "fn"
            and e["v2"]["llm"] == "tp_type" and e["v2"]["baseline"] == "tp_type"),
        "scoring_recovered_in_llm_round": sorted(
            e["cve_id"] for e in rows if e["v1"]["llm"] == "fn" and e["v2"]["llm"] == "tp_type"
            and e["v2"]["baseline"] != "tp_type"),
        "regressed_unchanged": sorted(
            e["cve_id"] for e in rows if e["v1"]["llm"] == "fn" and e["v1"]["baseline"] == "tp"
            and str(e["v2"]["llm"]).startswith("fn") and _tp(e["v2"]["baseline"])),
        "arithmetic_check": (
            "v2能力新增 = v1新增14 − 降层file-only − 被baseline同获修正抵消 + llm轮计分恢复；"
            "实际与推算应在 baseline-v2.json capability_delta_v2.new_detected_in_llm 上一致"
        ),
    }
    return {
        "v1_headline": {
            "baseline": reports["prop"]["overall"],
            "llm": reports["prop-llm"]["overall"],
            "note": "v1 recall/F1 单位混用，仅作历史对照，不再作为标准指标",
        },
        "v2_headline": {rnd: round_results[rnd]["scoring_v2"] for rnd in ("prop", "prop-llm")},
        "reconciliation_v1_new14_to_v2_capability_delta": reconciliation,
        "capability_delta_v2": {
            "new_detected_in_llm": sorted(e["cve_id"] for e in rows if not _tp(e["v2"]["baseline"]) and _tp(e["v2"]["llm"])),
            "lost_in_llm": sorted(e["cve_id"] for e in rows if _tp(e["v2"]["baseline"]) and not _tp(e["v2"]["llm"])),
            "tier_changes": [
                {"cve_id": e["cve_id"], "baseline": e["v2"]["baseline"], "llm": e["v2"]["llm"]}
                for e in rows
                if e["v2"]["baseline"] != e["v2"]["llm"] and "capability_change_v2" not in e
            ],
        },
        "per_case": rows,
    }


def _audit_lists(reports, round_results) -> dict:
    """验收要求的审计清单：v1 新增 14 / 退步 1 / post 同族 15（重叠去重）。"""
    base_v1 = {c["cve_id"]: c for c in reports["prop"]["per_case"]}
    llm_v1 = {c["cve_id"]: c for c in reports["prop-llm"]["per_case"]}
    new14 = [
        {
            "cve_id": cve,
            "cwe": llm_v1[cve].get("cwe"),
            "v1_tp_detail": llm_v1[cve].get("tp_detail"),
            "v2_class_baseline": round_results["prop"]["per_case_v2"].get(cve),
            "v2_class_llm": round_results["prop-llm"]["per_case_v2"].get(cve),
        }
        for cve in sorted(llm_v1)
        if llm_v1[cve].get("tp") and not base_v1.get(cve, {}).get("tp")
    ]
    regressed = [
        {"cve_id": cve,
         "v1_tp_detail_baseline": base_v1[cve].get("tp_detail"),
         "v2_class_baseline": round_results["prop"]["per_case_v2"].get(cve),
         "v2_class_llm": round_results["prop-llm"]["per_case_v2"].get(cve)}
        for cve in V1_REGRESSED if base_v1.get(cve, {}).get("tp") and not llm_v1.get(cve, {}).get("tp")
    ]
    post15 = [
        {"cve_id": cve,
         "v1_safe_fp_detail": llm_v1[cve].get("safe_fp_detail"),
         "v2_post_same_family": cve in round_results["prop-llm"]["scoring_v2"]["pairwise"]["post_same_family_cases"]}
        for cve in sorted(llm_v1)
        if llm_v1[cve].get("safe_fp_strong")
    ]
    return {
        "v1_new_in_llm": new14,
        "v1_regressed": regressed,
        "v1_post_same_family": post15,
        "overlap_dedup_note": "三清单按 cve_id 去重；新增14 ∩ post同族15 的案例在 audit_flags 同时带两个标记",
        "counts": {"new": len(new14), "regressed": len(regressed), "post_same_family": len(post15)},
    }


def _ledger(scans, reports) -> dict:
    """scan/attempt/token 台账：引用行 vs 全部行，重试与僵尸单列（凭据已脱敏）。"""
    cited = _cited_scan_ids(reports)
    cited_ids = set().union(*cited.values()) if cited else set()
    cited_rows = [s for s in scans if s["id"] in cited_ids]
    extra_rows = [s for s in scans if s["id"] not in cited_ids]

    def tok(rows):
        t = sum(int(s.get("tokens_used") or 0) for s in rows)
        agent = sum(int(((s.get("token_usage") or {}) or {}).get("agent_scan_tokens") or 0) for s in rows)
        adv = sum(int(((s.get("token_usage") or {}) or {}).get("adversarial_tokens") or 0) for s in rows)
        req = sum(int(s.get("llm_requests_count") or 0) for s in rows)
        return {"scans": len(rows), "tokens_used": t, "agent_scan_tokens": agent,
                "adversarial_tokens": adv, "llm_requests_count": req}

    by_round = {}
    for rnd, ids in cited.items():
        rows = [s for s in scans if s["id"] in set(ids)]
        by_round[rnd] = tok(rows)
    zombies = [s for s in extra_rows if s["status"] == "running"]
    dup_completed = [
        {"name": s["name"], "id": s["id"], "tokens_used": s.get("tokens_used"),
         "token_usage": s.get("token_usage")}
        for s in extra_rows if s["status"] == "completed"
    ]
    failed = [s for s in scans if s["status"] not in ("completed", "running")]
    return {
        "cited_total": tok(cited_rows),
        "by_round_cited": by_round,
        "extra_rescans_not_cited": {
            "summary": tok(extra_rows),
            "zombie_running": [{"id": s["id"], "name": s["name"]} for s in zombies],
            "duplicate_completed": dup_completed,
            "failed": [{"id": s["id"], "name": s["name"], "status": s["status"]} for s in failed],
            "note": "额外重扫行不改动、不删除；其 token 计入成本口径但报告未引用（MERO-12 遗留问题的台账对账）。",
        },
        "cost": {"usd": None,
                 "note": "未验证：无账单可对账，历史统一单价（$52.84/26.42M）不再沿用（计划要求按实际计费核算）"},
    }


def _write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "freeze":
        return freeze()
    if cmd == "evaluate":
        return evaluate()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
