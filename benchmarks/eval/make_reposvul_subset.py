#!/usr/bin/env python3
"""从 ReposVul 数据集（ICSE'24，仓库级真实 CVE）抽取分层子集，生成评测清单。

用法：
    python3 benchmarks/eval/make_reposvul_subset.py [--total 50] [--seed 42]
        [--languages java,python] [--sampling proportional|stratified]

前置：benchmarks/fetch.sh 已下载 ReposVul 分卷（NDJSON）到
      benchmarks/third_party/reposvul/reposvul-{java,python}.ndjson

输出：benchmarks/reposvul_subset_manifest.json
    {"cases": [
        {"cve_id": "CVE-2013-0158", "cwe": "CWE-79", "cwe_num": 79,
         "language": "java", "project": "jenkinsci/jenkins",
         "vuln_files": [{"file": "core/src/.../X.java", "language": "java",
                          "patched": true, "functions": 2}],
         "context_files": 3, "total_details": 5, "source_volume": "java"}, ...]}

抽样口径（确定性，seed 可复现）：
  - 漏洞文件金标准 = details 中 function_before 非空的文件（数据集自补丁
    hunk 解缠出的漏洞函数标注；测试文件/顺手重构无函数标注）
  - 一条 CVE 多条记录（多个补丁提交）时取「带函数标注的 py/java 文件数」
    最多的一条，保证金标准最强
  - 过滤：usable CWE（剔除 NVD-CWE-noinfo/Unknown）、目标语言文件
    code_before 非空
  - 抽样（--sampling，默认 proportional）：
      proportional  按 (language, cwe) 层池内占比分配名额（最大余数法），
                    样本构成镜像池子 —— 大 CWE 按体量进样本（audit
                    2026-11：旧的多样性分层把注入族压到 8%、授权类抬到
                    40%，与池构成 33%/12% 严重背离，Recall 被系统性低估）
      stratified    每层至少 1 例的多样性分层（旧口径，历史基线复现用）

配对评测口径见 run_benchmark.py 的 reposvul target：
  pre-patch（code_before 全量暂存）测检出；post-patch（应用修复后的 code）
  测 safe 侧 FP；pairwise = 检出 且 修复后不再报。
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = BENCH_ROOT / "third_party" / "reposvul"
VOLUMES = ("java", "python")
OUT_PATH = BENCH_ROOT / "reposvul_subset_manifest.json"

# ReposVul 的 file_language 取值（小写）；只把这些当源码文件。
SOURCE_FILE_LANGS = {"java", "py", "python", "cc", "c", "h", "js", "ts"}
# CLI 语言名 → 数据集 file_language 别名（如 python 卷里文件标的是 'py'）
LANG_ALIASES = {
    "python": {"python", "py"},
    "java": {"java"},
    "c": {"c"},
    "c++": {"cc", "cpp", "cxx", "c++", "h"},
    "javascript": {"js"},
    "typescript": {"ts"},
}
_CWE_NUM_RE = re.compile(r"CWE-(\d+)")


def usable_cwes(rec: dict) -> list[str]:
    """剔除 NVD-CWE-noinfo / Unknown 等无信息 CWE。"""
    out = []
    for c in rec.get("cwe_id") or []:
        c = str(c or "").strip()
        if not c:
            continue
        low = c.lower()
        if "noinfo" in low or "unknown" in low or c.lower() == "nvd-cwe":
            continue
        out.append(c)
    return out


def vuln_details(rec: dict, languages: set[str], main_code_only: bool = True) -> list[dict]:
    """带函数标注 + 目标语言 + code_before 非空的 details = 漏洞文件。

    main_code_only：优先取非测试路径的标注文件——测试文件上的标注
    （数据集解缠时把 PoC/回归测试也算进来了）对扫描器是「该不该扫测试」
    的问题而非检测能力问题，默认剔除；全为测试文件时返回空（该 CVE
    落出抽样池，funnel 记为 test_only）。
    """
    out = []
    for det in rec.get("details") or []:
        if not (det.get("function_before") or []):
            continue
        if not (det.get("code_before") or "").strip():
            continue
        fl = str(det.get("file_language") or "").lower()
        if fl not in languages:
            continue
        if main_code_only and _is_test_path(det.get("file_name") or ""):
            continue
        out.append(det)
    return out


def _is_test_path(path: str) -> bool:
    p = path.lower()
    return (
        "/test/" in p
        or "/tests/" in p
        or p.startswith("test/")
        or p.startswith("tests/")
        or p.endswith("test.java")
        or p.endswith("tests.java")
        or "/__tests__/" in p
        or "/spec/" in p
        or "test_" in Path(p).name
        or Path(p).name.startswith("test")
    )


def context_count(rec: dict) -> int:
    """code_before 非空但不带函数标注的文件数（暂存时作为仓库上下文）。"""
    n = 0
    for det in rec.get("details") or []:
        if (det.get("code_before") or "").strip() and not (det.get("function_before") or []):
            n += 1
    return n


def pick_best_record(
    records: list[tuple[dict, str]], languages: set[str]
) -> tuple[dict, list[dict], str]:
    """同 CVE 多条记录取金标准最强者：漏洞文件多 > detail 多。"""
    best, vol = sorted(
        records,
        key=lambda rv: (len(vuln_details(rv[0], languages)), len(rv[0].get("details") or [])),
        reverse=True,
    )[0]
    return best, vuln_details(best, languages), vol


def build_case(rec: dict, vds: list[dict], volume: str) -> dict:
    primary_lang = Counter(str(d.get("file_language") or "").lower() for d in vds).most_common(1)[
        0
    ][0]
    primary_lang = "python" if primary_lang in ("py", "python") else primary_lang
    cwes = usable_cwes(rec)
    return {
        "cve_id": rec["cve_id"],
        "cwe": cwes[0] if cwes else None,
        "cwe_num": int(m.group(1)) if cwes and (m := _CWE_NUM_RE.match(cwes[0])) else None,
        "cwe_all": cwes,
        "language": primary_lang,
        "project": rec.get("project"),
        "commit_id": rec.get("commit_id"),
        "commit_date": rec.get("commit_date"),
        "publish_date": rec.get("publish_date"),
        "cvss": rec.get("cvss"),
        "vuln_files": [
            {
                "file": det["file_name"],
                "language": str(det.get("file_language") or "").lower(),
                # 有修复版 code 且与漏洞版不同 → 可做 post-patch 配对
                "patched": bool((det.get("code") or "").strip())
                and det.get("code") != det.get("code_before"),
                "functions": len(det.get("function_before") or []),
            }
            for det in vds
        ],
        "context_files": context_count(rec),
        "total_details": len(rec.get("details") or []),
        "source_volume": volume,
    }


def load_records_for(wanted_cves: set[str], languages: set[str] | None = None) -> dict[str, dict]:
    """供 run_benchmark 复用：流式扫两卷，返回每个所需 CVE 的最优记录。

    「最优」口径与抽样时一致（漏洞文件多 > detail 多），保证 selfcheck
    与评测暂存的内容和 manifest 生成时同源。languages 传 manifest 的
    languages 字段（已展开别名）。
    """
    if not languages:
        languages = set()
        for aliases in LANG_ALIASES.values():
            languages |= aliases
    by_cve: dict[str, list[tuple[dict, str]]] = defaultdict(list)
    for vol in VOLUMES:
        path = DATA_DIR / f"reposvul-{vol}.ndjson"
        if not path.exists():
            path = DATA_DIR / f"reposvul-{vol}.zip"
            if not path.exists():
                continue
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("cve_id") in wanted_cves:
                    by_cve[rec["cve_id"]].append((rec, vol))
    return {cve: pick_best_record(records, languages)[0] for cve, records in by_cve.items()}


def stratified_sample(cases: list[dict], total: int, seed: int) -> list[dict]:
    """先按语言配额（比例 + 双方至少 30%），语言内再按 CWE 分层。

    单层 (language, cwe) 直接配最小配额会被多 CWE 的语言挤占
    （首轮 50 例全落 java），语言配额先行才能保证 py/java 都进样本。
    """
    rng = random.Random(seed)
    by_lang: dict[str, list[dict]] = defaultdict(list)
    for c in cases:
        by_lang[c["language"]].append(c)
    langs = sorted(by_lang)
    if not langs:
        return []

    if len(langs) == 1:
        lang_quota = {langs[0]: total}
    else:
        weights = {lang: len(by_lang[lang]) for lang in langs}
        wsum = sum(weights.values())
        lang_quota = {
            lang: max(round(total * 0.3), round(total * weights[lang] / wsum)) for lang in langs
        }
        # 收敛到 total：从配额最大的语言扣
        while sum(lang_quota.values()) > total:
            big = max(lang_quota, key=lambda lang: lang_quota[lang])
            if lang_quota[big] <= round(total * 0.3):
                break
            lang_quota[big] -= 1

    picked: list[dict] = []
    for lang in langs:
        quota = lang_quota[lang]
        buckets: dict[str, list[dict]] = defaultdict(list)
        for c in by_lang[lang]:
            buckets[c["cwe"] or "noinfo"].append(c)
        strata = sorted(buckets)
        weights = {s: max(len(buckets[s]), 1) for s in strata}
        wsum = sum(weights.values())
        alloc = {s: max(1, round(quota * weights[s] / wsum)) for s in strata}
        while sum(alloc.values()) > quota and any(v > 1 for v in alloc.values()):
            big = max(alloc, key=lambda s: alloc[s])
            if alloc[big] <= 1:
                break
            alloc[big] -= 1
        lang_picked = 0
        for s in strata:
            pool = buckets[s][:]
            rng.shuffle(pool)
            take = min(alloc[s], quota - lang_picked, total - len(picked), len(pool))
            picked.extend(pool[:take])
            lang_picked += take
            if lang_picked >= quota or len(picked) >= total:
                break
    rng.shuffle(picked)
    return picked[:total]


def proportional_sample(cases: list[dict], total: int, seed: int) -> list[dict]:
    """按 (language, cwe) 层在池中的占比分配名额（最大余数法），层内随机。

    与 stratified（每层保底 1 例、多样性优先）相反：名额随层体量走，
    样本的族构成≈池子构成 —— 高频 CWE 多进、长尾小 CWE 大多不进，
    基准数字因此可外推到整个池子。
    """
    rng = random.Random(seed)
    buckets: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for c in cases:
        buckets[(c["language"], c["cwe"] or "noinfo")].append(c)
    if not buckets:
        return []
    strata = sorted(buckets)
    n_pool = len(cases)
    exact = {s: total * len(buckets[s]) / n_pool for s in strata}
    alloc = {s: min(int(exact[s]), len(buckets[s])) for s in strata}

    # 最大余数法补齐到 total：小数余量大的层优先 +1，层满则跳过
    remaining = total - sum(alloc.values())
    by_remainder = sorted(strata, key=lambda s: exact[s] - int(exact[s]), reverse=True)
    while remaining > 0:
        progressed = False
        for s in by_remainder:
            if remaining <= 0:
                break
            if alloc[s] < len(buckets[s]):
                alloc[s] += 1
                remaining -= 1
                progressed = True
        if not progressed:  # 所有层已满（total > 池子）
            break

    picked: list[dict] = []
    for s in strata:
        pool = buckets[s][:]
        rng.shuffle(pool)
        picked.extend(pool[: alloc[s]])
    rng.shuffle(picked)
    return picked


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--total", type=int, default=50)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument(
        "--languages",
        default="java,python",
        help="目标源码语言（ReposVul file_language 取值，逗号分隔）",
    )
    ap.add_argument(
        "--sampling",
        choices=("proportional", "stratified"),
        default="proportional",
        help="抽样模式：proportional=按池内占比（默认，可外推全池）；"
        "stratified=每层保底 1 例的多样性分层（旧口径）",
    )
    args = ap.parse_args()
    languages: set[str] = set()
    for name in (x.strip().lower() for x in args.languages.split(",") if x.strip()):
        languages |= LANG_ALIASES.get(name, {name})

    funnel = {
        "records": 0,
        "unique_cves": 0,
        "with_usable_cwe": 0,
        "with_vuln_details": 0,
        "test_only_gt": 0,
        "eligible": 0,
    }
    by_cve: dict[str, list[tuple[dict, str]]] = defaultdict(list)
    for vol in VOLUMES:
        path = DATA_DIR / f"reposvul-{vol}.ndjson"
        if not path.exists():
            # 兼容手下载的原始 .zip 扩展名（内容同为 NDJSON）
            alt = DATA_DIR / f"reposvul-{vol}.zip"
            if not alt.exists():
                raise SystemExit(f"[err] 缺数据卷 {path}（先跑 benchmarks/fetch.sh）")
            path = alt
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                funnel["records"] += 1
                by_cve[rec["cve_id"]].append((rec, vol))

    cases: list[dict] = []
    funnel["unique_cves"] = len(by_cve)
    for _cve_id, records in by_cve.items():
        best, vds, vol = pick_best_record(records, languages)
        if usable_cwes(best):
            funnel["with_usable_cwe"] += 1
        if not vds:
            if vuln_details(best, languages, main_code_only=False):
                funnel["test_only_gt"] += 1
            continue
        funnel["with_vuln_details"] += 1
        if not usable_cwes(best):
            continue  # 无 CWE 无法做类型匹配，默认剔除
        funnel["eligible"] += 1
        cases.append(build_case(best, vds, vol))

    print(f"[funnel] {funnel}")
    if args.sampling == "stratified":
        subset = stratified_sample(cases, args.total, args.seed)
    else:
        subset = proportional_sample(cases, args.total, args.seed)

    patched = sum(1 for c in subset if any(f["patched"] for f in c["vuln_files"]))
    manifest = {
        "version": 1,
        "seed": args.seed,
        "sampling": args.sampling,
        "dataset": "ReposVul (ICSE'24, arXiv:2401.13169)",
        "volumes": [f"third_party/reposvul/reposvul-{v}.ndjson" for v in VOLUMES],
        "languages": sorted(languages),
        "total_pool": len(cases),
        "selected": len(subset),
        "pairable_count": patched,
        "funnel": funnel,
        "strata_dist": dict(sorted(Counter(f"{c['language']}/{c['cwe']}" for c in subset).items())),
        "cases": subset,
    }
    OUT_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"[ok] 写出 {OUT_PATH} (sampling={args.sampling}, {len(subset)} 例, "
        f"可配对 {patched} 例, 池 {len(cases)})"
    )
    print(f"[ok] 分层分布: {manifest['strata_dist']}")


if __name__ == "__main__":
    main()
