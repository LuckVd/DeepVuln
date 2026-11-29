#!/usr/bin/env python3
"""DeepVuln 基准评测脚本。

模式：
  --mode selfcheck   离线自检（真值标注 ↔ 文件一致性），不需要 Web 服务
  --mode api         走 DeepVuln Web API 提交扫描并统计 P/R（默认）

目标：
  mini               benchmarks/mini 三语言 9 例（vuln/safe 成对，P/R）
  owasp-subset       owasp_subset_manifest.json 抽取的 BenchmarkJava 子集（P/R，先暂存再扫）
  reposvul           reposvul_subset_manifest.json 真实 CVE 子集（泛化主基准；
                     pre/post 双扫 + pairwise 配对判定，--reposvul-limit/--reposvul-skip-post）
  owasp-full         全量 2740 用例目录（探索性，只报计数）
  securityeval       SecurityEval Testcases_Insecure_Code（探索性）
  gotestbench        go-test-bench 项目级（探索性）
  djangonv           django.nV 项目级（探索性）

环境变量：
  DEEPVULN_URL       默认 http://127.0.0.1:8000
  DEEPVULN_USER / DEEPVULN_PASS   JWT 登录（可选）
  DEEPVULN_API_KEY   API key（可选）

示例：
  python3 benchmarks/eval/run_benchmark.py --target mini --mode selfcheck
  python3 benchmarks/eval/run_benchmark.py --target mini \
      --engines semgrep,ast,codeql --api-url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

BENCH_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = BENCH_ROOT.parent
MINI_ROOT = BENCH_ROOT / "mini"
TRUTH_PATH = MINI_ROOT / "truth.json"
MANIFEST_PATH = BENCH_ROOT / "owasp_subset_manifest.json"
REPOSVUL_MANIFEST_PATH = BENCH_ROOT / "reposvul_subset_manifest.json"
RESULTS_DIR = BENCH_ROOT / "results"

TERMINAL_STATUSES = {"completed", "failed", "cancelled", "error"}
EXPLORATORY_TARGETS = {
    "securityeval": "third_party/securityeval/Testcases_Insecure_Code",
    "gotestbench": "third_party/go-test-bench",
    "djangonv": "third_party/django-nv",
    "owasp-full": "third_party/owasp-benchmark/testcode",
}


# --------------------------------------------------------------------------- HTTP 客户端
class ApiClient:
    def __init__(self, base_url: str, timeout: int = 120) -> None:
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.token: str | None = None
        self.api_key = os.environ.get("DEEPVULN_API_KEY")
        user, passwd = os.environ.get("DEEPVULN_USER"), os.environ.get("DEEPVULN_PASS")
        if user and passwd and not self.api_key:
            self._login(user, passwd)

    def _login(self, user: str, passwd: str) -> None:
        data = self.request(
            "POST", "/api/v1/auth/login", payload={"username": user, "password": passwd}
        )
        for key in ("access_token", "token", "accessToken"):
            if isinstance(data, dict) and data.get(key):
                self.token = data[key]
                break
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                self.token = data["data"].get(key)
        print(f"[auth] 登录{'成功' if self.token else '失败（响应无 token 字段）'}")

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        elif self.api_key:
            h["X-API-Key"] = self.api_key
        return h

    def request(
        self, method: str, path: str, payload: dict | None = None, raw: bool = False
    ) -> dict:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers=self._headers(),
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode()
                return json.loads(body) if body and not raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode()[:500]
            raise SystemExit(f"[err] HTTP {exc.code} {method} {path}: {detail}") from exc


# --------------------------------------------------------------------------- 扫描生命周期
def create_and_run_scan(
    api: ApiClient,
    source_path: Path,
    name: str,
    engines: list[str] | None,
    extra_config: dict,
    poll_timeout: int,
) -> dict:
    config: dict = dict(extra_config or {})
    if engines:
        config["engines"] = engines
    payload = {
        "name": name,
        "source_type": "local",
        "source_path": str(source_path),
        "scan_type": "full",
    }
    if config:
        payload["config"] = config
    created = api.request("POST", "/api/v1/scans", payload)
    scan_id = created.get("id") or created.get("data", {}).get("id")
    if scan_id is None:
        raise SystemExit(f"[err] 创建扫描未返回 id: {json.dumps(created)[:300]}")
    api.request("POST", f"/api/v1/scans/{scan_id}/start")
    return _poll(api, scan_id, poll_timeout)


def _poll(api: ApiClient, scan_id, poll_timeout: int) -> dict:
    deadline = time.time() + poll_timeout
    last = ""
    while time.time() < deadline:
        snap = api.request("GET", f"/api/v1/scans/{scan_id}")
        status = str(snap.get("status", ""))
        if status != last:
            print(f"  [scan {scan_id}] status -> {status}")
            last = status
        if status in TERMINAL_STATUSES:
            return snap
        time.sleep(10)
    raise TimeoutError(f"扫描 {scan_id} 超过 {poll_timeout}s 未结束")


def fetch_findings(api: ApiClient, scan_id, page_size: int = 200) -> list[dict]:
    items: list[dict] = []
    page = 1
    while True:
        resp = api.request(
            "GET", f"/api/v1/scans/{scan_id}/findings?page={page}&page_size={page_size}"
        )
        batch = (resp.get("findings") or resp.get("items") or []) if isinstance(resp, dict) else []
        items.extend(batch)
        total = int(resp.get("total", len(items)))
        if len(items) >= total or not batch:
            break
        page += 1
    return items


# --------------------------------------------------------------------------- 匹配与指标
def _finding_text(f: dict) -> str:
    return " ".join(str(f.get(k) or "") for k in ("vuln_type", "title")).lower()


def _basename(p: str | None) -> str:
    return Path(p or "").name.lower()


_SINK_FAMILY_TOKENS: dict[str, tuple[str, ...]] = {
    "sql-injection": ("sql", "sqli"),
    "command-injection": ("command", "cmd", "cmdi"),
    "code-injection": ("code", "eval"),
    "ssrf": ("ssrf",),
    "weak-hash": ("md5", "sha1", "weak", "crypto", "hash"),
}


def _family_tokens(case) -> tuple[str, ...]:
    """Type-family tokens for a case, derived from its sink_comment.

    Audit 2026-09 fix: matching on the raw ``cwe_keywords`` swallowed
    cross-type FPs — the generic keyword "injection" matched
    *any* ``*_injection`` vuln_type, so a command_injection finding on a
    sql case was counted as a duplicate TP instead of an FP (and the
    reverse inflated precision in both directions). Family tokens are
    distinctive per type so cross-type findings never match.
    """
    comment = str(case.get("sink_comment") or "").lower()
    for sig, tokens in _SINK_FAMILY_TOKENS.items():
        if sig in comment:
            return tokens
    # Fallback: keep the case's own keywords minus generic carriers.
    return tuple(
        kw
        for kw in (case.get("cwe_keywords") or [])
        if kw
        not in (
            "injection",
            "rce",
            "dynamic",
            "exec",
            "process",
            "outbound",
            "fetch",
            "broken crypto",
        )
    )


def _rel_to_case(p: str, case) -> str:
    """Normalize a finding path to be comparable with case vuln/safe files.

    Finding file_paths are relative to the *case scan directory* (e.g.
    ``vuln/main.go``, ``safe/main.go``) or absolute; truth files are
    relative to MINI_ROOT (e.g. ``go/sqli/vuln/main.go``). Return the
    case-dir-relative form from either.
    """
    p = (p or "").replace("\\", "/")
    case_dir = (case.get("dir") or "").replace("\\", "/").rstrip("/")
    if case_dir and case_dir + "/" in p:
        p = p.split(case_dir + "/", 1)[1]
    elif "://" in p:  # pragma: no cover - not expected for mini
        p = p.split("://", 1)[1]
    return p.strip("/").lower()


def evaluate_mini_cases(findings: list[dict], truth: dict) -> dict:
    """按 case 归属判定：TP=vuln 文件且类型关键词匹配；FP=safe 文件任何 finding 或类型不符。

    Audit 2026-09 fix: findings are tagged with their case id by
    ``run_mini`` (``_benchmark_case``), and file attribution uses the
    case-relative path (``vuln/...`` vs ``safe/...``) instead of basenames.
    Basename matching silently swallowed real safe-file FPs: all Go cases
    share ``main.go`` and every Java pair shares a Servlet name, so the old
    ``all_vuln_bases`` dict collapsed cases and same-type findings on safe
    files were mis-attributed to other cases' vuln files.
    """
    tp, fn = [], []
    fp_safe, fp_other = [], []
    hit: set[str] = set()

    case_by_id = {c["id"]: c for c in truth["cases"]}

    for f in findings:
        cid = f.get("_benchmark_case")
        if cid is not None and cid in case_by_id:
            case = case_by_id[cid]
        else:
            # Untagged finding (external use): attribute by unique case-relative
            # path match; ambiguous → unknown-file FP rather than a guess.
            base_l = Path(f.get("file_path") or "").name.lower()
            candidates = [
                c
                for c in truth["cases"]
                if _rel_to_case(c["vuln_file"], c) == base_l
                or _rel_to_case(c["safe_file"], c) == base_l
            ]
            if len(candidates) != 1:
                fp_other.append({"case": None, "reason": "unknown-file", "finding": f})
                continue
            case = candidates[0]
            cid = case["id"]

        vuln_rel = _rel_to_case(case["vuln_file"], case)
        safe_rel = _rel_to_case(case["safe_file"], case)
        fpath = _rel_to_case(f.get("file_path") or "", case)
        text = _finding_text(f)
        text_ok = any(tok in text for tok in _family_tokens(case))

        if fpath == vuln_rel and text_ok:
            if cid not in hit:
                hit.add(cid)
                tp.append({"case": cid, "cwe": case["cwe"], "finding": f})
            # else: duplicate of an already-counted TP — ignore.
        elif fpath == vuln_rel:
            fp_other.append({"case": cid, "reason": "type-mismatch", "finding": f})
        elif fpath == safe_rel:
            fp_safe.append({"safe_file": safe_rel, "finding": f})
        else:
            fp_other.append({"case": cid, "reason": "unknown-file", "finding": f})

    for case in truth["cases"]:
        if case["id"] not in hit:
            fn.append({"case": case["id"], "cwe": case["cwe"]})
    return {"tp": tp, "fp_safe": fp_safe, "fp_other": fp_other, "fn": fn}


def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return round(precision, 3), round(recall, 3), round(f1, 3)


def summarize_mini(m: dict, truth: dict) -> dict:
    tp, fp, fn = len(m["tp"]), len(m["fp_safe"]) + len(m["fp_other"]), len(m["fn"])
    p, r, f1 = prf(tp, fp, fn)
    by_lang = defaultdict(lambda: {"tp": 0, "fn": 0})
    lang_of = {c["id"]: c["language"] for c in truth["cases"]}
    for t in m["tp"]:
        by_lang[lang_of[t["case"]]]["tp"] += 1
    for x in m["fn"]:
        by_lang[lang_of[x["case"]]]["fn"] += 1
    langs = {}
    for lang, v in sorted(by_lang.items()):
        lp, lr, lf1 = prf(v["tp"], 0, v["fn"])
        langs[lang] = {"tp": v["tp"], "fn": v["fn"], "recall": lr}
    return {
        "overall": {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1},
        "by_language": langs,
        "detail": m,
    }


# --------------------------------------------------------------------------- 自检
def selfcheck_mini() -> int:
    truth = json.loads(TRUTH_PATH.read_text(encoding="utf-8"))
    ok = True
    for case in truth["cases"]:
        vuln = MINI_ROOT / case["vuln_file"]
        safe = MINI_ROOT / case["safe_file"]
        problems: list[str] = []
        if not vuln.exists():
            problems.append(f"缺文件 {vuln}")
        else:
            hits = [
                ln
                for ln in vuln.read_text(encoding="utf-8").splitlines()
                if case["sink_comment"] in ln
            ]
            if len(hits) != 1:
                problems.append(f"{vuln.name} 中 sink_comment 出现 {len(hits)} 次（应为 1）")
        if not safe.exists():
            problems.append(f"缺文件 {safe}")
        elif "SINK:" in safe.read_text(encoding="utf-8"):
            problems.append(f"{safe} 不应含 SINK 注释")
        if problems:
            ok = False
            print(f"[FAIL] {case['id']}: " + "; ".join(problems))
        else:
            print(f"[ok] {case['id']} ({case['language']}, {case['cwe']})")
    print("===> selfcheck " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def selfcheck_owasp() -> int:
    if not MANIFEST_PATH.exists():
        print("[FAIL] 缺少 owasp_subset_manifest.json —— 先跑 make_owasp_subset.py")
        return 1
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    missing = [
        c["file"]
        for c in man["cases"]
        if not (BENCH_ROOT / "third_party/owasp-benchmark/testcode" / c["file"]).exists()
    ]
    if missing:
        print(f"[FAIL] {len(missing)} 个用例缺源文件")
        return 1
    print(
        f"[ok] manifest {man['selected']} 例（pos={man['pos_count']} neg={man['neg_count']}）源文件齐全"
    )
    print("===> selfcheck PASS")
    return 0


# --------------------------------------------------------------------------- 各 target 运行
def stage_owasp_subset() -> Path:
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    stage = RESULTS_DIR / "owasp_stage"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    src_root = BENCH_ROOT / "third_party/owasp-benchmark/testcode"
    for c in man["cases"]:
        shutil.copy2(src_root / c["file"], stage / c["file"])
    print(f"[stage] 暂存 {len(man['cases'])} 个用例 -> {stage}")
    return stage


def run_owasp_subset(api: ApiClient, args) -> dict:
    man = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    stage = stage_owasp_subset()
    snap = create_and_run_scan(
        api,
        stage,
        f"benchmark-owasp-subset-{args.tag}",
        args.engines,
        args.config_json,
        args.poll_timeout,
    )
    findings = fetch_findings(api, snap["id"])
    print(f"[findings] 共 {len(findings)} 条")

    flagged: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        flagged[_basename(f.get("file_path"))].append(f)
    tp, fp, fn, tn = 0, 0, 0, 0
    detail_rows = []
    for c in man["cases"]:
        found = flagged.get(_basename(c["file"]), [])
        if c["real_vuln"] and found:
            tp += 1
        elif c["real_vuln"]:
            fn += 1
        elif found:
            fp += 1
        else:
            tn += 1
        detail_rows.append(
            {**c, "found": len(found), "engines": sorted({f.get("engine") for f in found})}
        )
    p, r, f1 = prf(tp, fp, fn)
    result = {
        "target": "owasp-subset",
        "scan_id": snap.get("id"),
        "status": snap.get("status"),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": p,
        "recall": r,
        "f1": f1,
        "raw_findings_count": len(findings),
        "per_case": detail_rows,
    }
    _print_confusion(result)
    return result


# --------------------------------------------------------------------------- ReposVul
def run_reposvul(api: ApiClient, args) -> dict:
    """ReposVul 仓库级真实 CVE 基准（pairwise 口径）。

    每例两扫：pre-patch（code_before 全量暂存）测检出，post-patch（修复版
    code 覆写漏洞文件）测 safe 侧 FP。pairwise 通过 = 检出且修复后不再报
    同族 finding（PrimeVul 式配对判定）。
    """
    import make_reposvul_subset as rsv

    man = json.loads(REPOSVUL_MANIFEST_PATH.read_text(encoding="utf-8"))
    cases = man["cases"]
    if getattr(args, "reposvul_limit", 0):
        cases = cases[: args.reposvul_limit]
    wanted = {c["cve_id"] for c in cases}
    print(
        f"[reposvul] 载入 {len(cases)} 例（manifest 池 {man['selected']}，"
        f"可配对 {man['pairable_count']}）..."
    )
    records = rsv.load_records_for(wanted, set(man.get("languages") or []))

    rows = []
    for case in cases:
        rec = records.get(case["cve_id"])
        if rec is None:
            rows.append({"cve_id": case["cve_id"], "error": "record-not-found"})
            continue
        row = _run_reposvul_case(api, case, rec, args)
        rows.append(row)

    result = _summarize_reposvul(rows, man, cases)
    o = result["overall"]
    pw = result["pairwise"]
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
    return result


def _run_reposvul_case(api: ApiClient, case: dict, rec: dict, args) -> dict:
    cve = case["cve_id"]
    stage = _stage_reposvul_case(case, rec)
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
        return row
    row["post_staged"] = stage["post"] is not None

    fam = _cwe_family_tokens(case.get("cwe_num"))
    row["type_open"] = fam is None

    snap = create_and_run_scan(
        api,
        stage["pre"],
        f"benchmark-reposvul-{cve}-{args.tag}",
        args.engines,
        args.config_json,
        args.poll_timeout,
    )
    pre_findings = fetch_findings(api, snap["id"])
    row["scans"]["pre"] = {
        "id": snap.get("id"),
        "status": snap.get("status"),
        "findings": len(pre_findings),
    }
    tp, dup, fp_cross, fp_context, func_hit = _match_reposvul_findings(pre_findings, case, rec, fam)
    row.update(
        {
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
        }
    )

    if stage["post"] is not None and not getattr(args, "reposvul_skip_post", False):
        snap2 = create_and_run_scan(
            api,
            stage["post"],
            f"benchmark-reposvul-{cve}-post-{args.tag}",
            args.engines,
            args.config_json,
            args.poll_timeout,
        )
        post_findings = fetch_findings(api, snap2["id"])
        row["scans"]["post"] = {
            "id": snap2.get("id"),
            "status": snap2.get("status"),
            "findings": len(post_findings),
        }
        safe_strong, safe_soft = _match_reposvul_post(post_findings, case, fam)
        row.update(
            {
                "safe_fp_strong": len(safe_strong),
                "safe_fp_soft": len(safe_soft),
                "safe_fp_detail": [
                    {"file": f[0], "vuln_type": f[1].get("vuln_type")} for f in safe_strong
                ],
            }
        )
    return row


def _safe_rel_path(name: str) -> Path | None:
    p = PurePosixPath((name or "").replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts:
        return None
    return p


def _stage_reposvul_case(case: dict, rec: dict) -> dict | None:
    """暂存 pre-patch（code_before）与 post-patch（code 覆写漏洞文件）目录。"""
    base = RESULTS_DIR / "reposvul_stage" / case["cve_id"]
    shutil.rmtree(base, ignore_errors=True)
    pre = base / "pre"
    pre.mkdir(parents=True)
    patched: list[tuple[Path, str]] = []
    for det in rec.get("details") or []:
        code_before = det.get("code_before") or ""
        if not code_before.strip():
            continue
        rel = _safe_rel_path(det.get("file_name") or "")
        if rel is None:
            continue
        dest = pre / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(code_before, encoding="utf-8", errors="replace")
        code_after = det.get("code") or ""
        if code_after.strip() and code_after != code_before:
            patched.append((rel, code_after))
    if not any(
        (pre / _safe_rel_path(f["file"])).exists()
        for f in case["vuln_files"]
        if _safe_rel_path(f["file"])
    ):
        return None
    post = None
    if patched:
        post = base / "post"
        shutil.copytree(pre, post)
        for rel, code_after in patched:
            (post / rel).write_text(code_after, encoding="utf-8", errors="replace")
    print(
        f"[stage] {case['cve_id']}: pre={sum(1 for _ in pre.rglob('*') if _.is_file())} files,"
        f" post={'yes' if post else 'no'}"
    )
    return {"pre": pre, "post": post}


def _cwe_family_tokens(cwe_num: int | None) -> tuple[str, ...] | None:
    """CWE → 漏洞族 token（用于 finding 类型匹配）；返回 None 表示只按文件匹配。

    token 刻意避开 "injection"/"rce" 这类泛化词（audit 2026-09 教训：
    泛化 token 让跨类型误报被记成 TP）。
    """
    m = {
        79: ("xss", "cross-site scripting", "cross site scripting"),
        89: ("sql", "sqli"),
        78: ("command", "cmd", "cmdi", "os.system"),
        94: ("eval", "code injection", "code-injection"),
        95: ("eval", "code injection", "code-injection"),
        918: ("ssrf", "server-side request", "server side request"),
        22: ("path traversal", "path-traversal", "directory traversal"),
        73: ("path traversal", "path-traversal", "file name", "filepath"),
        502: ("deserial", "pickle", "unserial", "object injection"),
        611: ("xxe", "xml external"),
        77: ("command", "cmd", "header injection"),
        327: ("crypto", "cipher", "encrypt", "decrypt", "weak hash", "hash"),
        328: ("hash", "md5", "sha1", "digest"),
        330: ("random", "weak rand"),
        340: ("random",),
        798: ("hardcoded", "hard-coded", "credential", "secret", "password"),
        259: ("hardcoded", "hard-coded", "password", "secret"),
        352: ("csrf", "cors", "origin validation"),
        346: ("csrf", "cors", "origin validation"),
        862: ("authorization", "authz", "access control", "privilege"),
        863: ("authorization", "authz", "access control", "privilege"),
        # 授权/权限族（ReposVul 真实 CVE 里最大的聚类）
        264: ("authorization", "authz", "access control", "privilege", "permission"),
        269: ("authorization", "authz", "access control", "privilege", "permission"),
        270: ("authorization", "authz", "access control", "privilege", "permission"),
        284: ("authorization", "authz", "access control", "privilege", "permission"),
        285: ("authorization", "authz", "access control", "privilege", "permission"),
        281: ("authorization", "authz", "access control", "privilege", "permission"),
        275: ("permission",),
        276: ("permission",),
        639: ("idor", "insecure direct object", "authorization", "access control"),
        # 认证族
        287: ("authentication", "authn", "login bypass", "auth bypass"),
        290: ("authentication", "authn", "bypass", "spoofing", "identity"),
        306: ("authentication", "authn", "missing auth"),
        305: ("authentication", "authn", "bypass"),
        255: ("credential", "password", "authentication"),
        # 证书/TLS 族
        295: ("certificate", "tls", "ssl", "hostname verification"),
        347: ("certificate", "tls", "ssl", "hostname verification"),
        345: ("signature", "verification"),
        310: ("crypto", "cipher", "random", "hash", "encrypt", "key"),
        # 信息暴露族
        200: ("information", "exposure", "disclosure", "info leak"),
        209: ("error message", "stack trace", "exposure", "disclosure"),
        213: ("exposure", "disclosure", "sensitive", "debug"),
        532: ("credential", "log", "secret", "sensitive"),
        # 其他可映射类
        601: ("redirect",),
        614: ("cookie", "secure flag"),
        326: ("crypto", "key size", "weak"),
        329: ("crypto", "iv", "nonce"),
        434: ("upload", "file upload"),
        401: ("memory leak",),
        476: ("null", "deref"),
        400: ("resource", "exhaust", "dos"),
        1333: ("regex", "redos", "denial of service"),
        1321: ("prototype",),
        134: ("format string", "format-string", "printf"),
        190: ("integer", "overflow", "arithmetic"),
        119: ("out-of-bounds", "buffer", "memory"),
        120: ("out-of-bounds", "buffer", "memory"),
        125: ("out-of-bounds", "buffer", "memory"),
        787: ("out-of-bounds", "buffer", "memory"),
        361: ("race", "thread", "concurrency", "toctou"),
        362: ("race", "thread", "concurrency", "toctou"),
        613: ("session", "timeout", "expiration"),
    }
    return m.get(cwe_num)


def _norm_path(p: str) -> str:
    return (p or "").replace("\\", "/").strip("/").lower()


def _finding_on_vuln_file(f: dict, case: dict) -> str | None:
    """返回命中的漏洞文件名（后缀匹配），未命中返回 None。"""
    fp = _norm_path(f.get("file_path"))
    if not fp:
        return None
    for vf in case["vuln_files"]:
        vfn = _norm_path(vf["file"])
        if fp == vfn or fp.endswith("/" + vfn):
            return vf["file"]
    return None


def _func_span(rec: dict, file_name: str) -> tuple[int, int] | None:
    """漏洞函数在 code_before 中的行区间（用于 function-hit 附加指标）。"""
    for det in rec.get("details") or []:
        if _norm_path(det.get("file_name") or "") != _norm_path(file_name):
            continue
        fns = det.get("function_before") or []
        code = det.get("code_before") or ""
        if not fns or not code:
            continue
        text = str(fns[0].get("function") or "")
        if not text.strip():
            continue
        idx = code.find(text[: min(len(text), 200)])
        if idx < 0:
            return None
        start = code.count("\n", 0, idx) + 1
        return start, start + text.count("\n") + 1
    return None


def _match_reposvul_findings(
    findings: list[dict], case: dict, rec: dict, fam: tuple[str, ...] | None
):
    """pre-patch findings 判定：TP / 同族重复 / 跨族 FP / 上下文 FP。"""
    tp, dup, fp_cross, fp_context = [], [], [], []
    hit_files: set[str] = set()
    func_hit = False
    spans = {vf["file"]: _func_span(rec, vf["file"]) for vf in case["vuln_files"]}
    for f in findings:
        vf = _finding_on_vuln_file(f, case)
        text = _finding_text(f)
        if vf is None:
            fp_context.append(f)
            continue
        type_ok = fam is None or any(tok in text for tok in fam)
        if type_ok:
            if vf not in hit_files:
                hit_files.add(vf)
                tp.append((vf, f))
                span = spans.get(vf)
                line = f.get("line_start")
                if span and line and span[0] <= int(line) <= span[1]:
                    func_hit = True
            else:
                dup.append((vf, f))  # 同文件同族多引擎印证：不重复计
        else:
            fp_cross.append((vf, f))
    return tp, dup, fp_cross, fp_context, func_hit


def _match_reposvul_post(findings: list[dict], case: dict, fam: tuple[str, ...] | None):
    """post-patch findings：同族=强 FP（破坏 pairwise），异族=软 FP。"""
    strong, soft = [], []
    for f in findings:
        vf = _finding_on_vuln_file(f, case)
        if vf is None:
            continue
        text = _finding_text(f)
        if fam is None or any(tok in text for tok in fam):
            strong.append((vf, f))
        else:
            soft.append((vf, f))
    return strong, soft


def _summarize_reposvul(rows: list[dict], man: dict, cases: list[dict]) -> dict:
    ok = [r for r in rows if "error" not in r]
    tp_cases = [r for r in ok if r.get("tp")]
    fn_cases = [r for r in ok if not r.get("tp")]
    fp_cross = sum(r.get("fp_cross", 0) for r in ok)
    fp_context = sum(r.get("fp_context", 0) for r in ok)
    pairable = [r for r in ok if r.get("post_staged") and r["scans"].get("post")]
    pair_ok = [r for r in pairable if r.get("tp") and not r.get("safe_fp_strong")]

    tp_f = sum(r.get("tp_findings", 0) for r in ok)
    p_strict, r_recall, f1 = prf(tp_f, fp_cross + fp_context, len(fn_cases))
    p_no_ctx, _, _ = prf(tp_f, fp_cross, len(fn_cases))

    by_lang = defaultdict(lambda: {"tp": 0, "fn": 0})
    for r in ok:
        by_lang[r["language"]]["tp" if r.get("tp") else "fn"] += 1

    fn_cwes = Counter(r["cwe"] for r in fn_cases)
    return {
        "target": "reposvul",
        "manifest": {
            "selected": man["selected"],
            "executed": len(cases),
            "pairable": man["pairable_count"],
        },
        "overall": {
            "cases": len(ok),
            "tp": len(tp_cases),
            "fn": len(fn_cases),
            "recall": r_recall,
            "finding_tp": tp_f,
            "fp_cross": fp_cross,
            "fp_context": fp_context,
            "precision_strict": p_strict,
            "precision_no_context": p_no_ctx,
            "f1": f1,
        },
        "pairwise": {
            "pairable": len(pairable),
            "passed": len(pair_ok),
            "accuracy": round(len(pair_ok) / len(pairable), 3) if pairable else None,
            "safe_fp_strong_cases": sum(1 for r in pairable if r.get("safe_fp_strong")),
        },
        "function_hit": {
            "of_tp_cases": sum(1 for r in tp_cases if r.get("function_hit")),
            "tp_cases": len(tp_cases),
        },
        "by_language": {k: dict(v) for k, v in sorted(by_lang.items())},
        "fn_by_cwe": dict(fn_cwes.most_common(10)),
        "per_case": rows,
    }


def selfcheck_reposvul() -> int:
    import make_reposvul_subset as rsv

    if not REPOSVUL_MANIFEST_PATH.exists():
        print("[FAIL] 缺少 reposvul_subset_manifest.json —— 先跑 make_reposvul_subset.py")
        return 1
    man = json.loads(REPOSVUL_MANIFEST_PATH.read_text(encoding="utf-8"))
    wanted = {c["cve_id"] for c in man["cases"]}
    records = rsv.load_records_for(wanted, set(man.get("languages") or []))
    problems = 0
    pairable = func_ann = 0
    for case in man["cases"]:
        rec = records.get(case["cve_id"])
        if rec is None:
            print(f"[FAIL] {case['cve_id']}: 数据卷中找不到记录")
            problems += 1
            continue
        det_by_file = {_norm_path(d.get("file_name") or ""): d for d in rec.get("details") or []}
        for vf in case["vuln_files"]:
            d = det_by_file.get(_norm_path(vf["file"]))
            if d is None or not (d.get("code_before") or "").strip():
                print(f"[FAIL] {case['cve_id']}: 漏洞文件缺 code_before: {vf['file']}")
                problems += 1
        if any(f["patched"] for f in case["vuln_files"]):
            pairable += 1
        if all(_func_span(rec, f["file"]) for f in case["vuln_files"]):
            func_ann += 1
    print(
        f"[ok] manifest {man['selected']} 例；记录齐全；可配对 {pairable}；"
        f"全文件函数行区间可定位 {func_ann}"
    )
    print("===> selfcheck " + ("PASS" if problems == 0 else f"FAIL ({problems})"))
    return 0 if problems == 0 else 1


def run_mini(api: ApiClient, args) -> dict:
    truth = json.loads(TRUTH_PATH.read_text(encoding="utf-8"))
    all_findings: list[dict] = []
    scans = []
    for case in truth["cases"]:
        case_dir = MINI_ROOT / case["dir"]
        print(f"[scan] case {case['id']} ({case['dir']})")
        snap = create_and_run_scan(
            api,
            case_dir,
            f"benchmark-mini-{case['id']}-{args.tag}",
            args.engines,
            args.config_json,
            args.poll_timeout,
        )
        fs = fetch_findings(api, snap["id"])
        print(f"  -> status={snap.get('status')} findings={len(fs)}")
        scans.append({"case": case["id"], "scan_id": snap.get("id"), "status": snap.get("status")})
        # Tag each finding with its case so evaluation never has to guess
        # from (colliding) basenames.
        for f in fs:
            f["_benchmark_case"] = case["id"]
        all_findings.extend(fs)
    matched = evaluate_mini_cases(all_findings, truth)
    summary = summarize_mini(matched, truth)
    result = {"target": "mini", "scans": scans, "raw_findings_count": len(all_findings), **summary}
    o = summary["overall"]
    print(
        f"\n[mini 结果] TP={o['tp']} FP={o['fp']}(safe:{len(summary['detail']['fp_safe'])}) "
        f"FN={o['fn']}  P={o['precision']} R={o['recall']} F1={o['f1']}"
    )
    for lang, v in summary["by_language"].items():
        print(f"  - {lang:<7} tp={v['tp']} fn={v['fn']} recall={v['recall']}")
    return result


def run_exploratory(api: ApiClient, target: str, args) -> dict:
    rel = EXPLORATORY_TARGETS[target]
    path = REPO_ROOT / rel
    if not path.exists():
        raise SystemExit(f"[err] 目标不存在: {path}（先跑 benchmarks/fetch.sh）")
    snap = create_and_run_scan(
        api,
        path,
        f"benchmark-{target}-{args.tag}",
        args.engines,
        args.config_json,
        args.poll_timeout,
    )
    findings = fetch_findings(api, snap["id"])
    by_engine = defaultdict(int)
    by_type = defaultdict(int)
    for f in findings:
        by_engine[f.get("engine")] += 1
        by_type[f.get("vuln_type")] += 1
    result = {
        "target": target,
        "path": rel,
        "scan_id": snap.get("id"),
        "status": snap.get("status"),
        "findings_total": len(findings),
        "by_engine": dict(sorted(by_engine.items(), key=lambda x: -x[1])),
        "by_vuln_type": dict(sorted(by_type.items(), key=lambda x: -x[1])[:20]),
    }
    print(f"\n[{target}] status={snap.get('status')} findings={len(findings)}")
    print(f"  by engine: {result['by_engine']}")
    print(f"  top vuln types: {list(result['by_vuln_type'].items())[:8]}")
    return result


def _print_confusion(r: dict) -> None:
    c = r["confusion"]
    print(
        f"\n[owasp-subset] TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']}  "
        f"P={r['precision']} R={r['recall']} F1={r['f1']}"
    )


# --------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--target",
        default="mini",
        choices=["mini", "owasp-subset", "reposvul"] + list(EXPLORATORY_TARGETS),
    )
    ap.add_argument("--mode", default="api", choices=["api", "selfcheck"])
    ap.add_argument("--api-url", default=os.environ.get("DEEPVULN_URL", "http://127.0.0.1:8000"))
    ap.add_argument(
        "--engines", default=None, help="逗号分隔，如 semgrep,ast,codeql；缺省用服务端默认引擎"
    )
    ap.add_argument("--config-json", default="{}", help="追加进 ScanConfig 的 JSON 片段")
    ap.add_argument("--poll-timeout", type=int, default=3600)
    ap.add_argument(
        "--reposvul-limit",
        type=int,
        default=0,
        help="reposvul：只跑前 N 例（0=全量；首轮回填建议 20）",
    )
    ap.add_argument(
        "--reposvul-skip-post",
        action="store_true",
        help="reposvul：跳过 post-patch 扫描（省一半 token，只出检出指标）",
    )
    ap.add_argument("--tag", default=datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"))
    args = ap.parse_args()

    if args.mode == "selfcheck":
        if args.target == "mini":
            return selfcheck_mini()
        if args.target == "owasp-subset":
            return selfcheck_owasp()
        if args.target == "reposvul":
            return selfcheck_reposvul()
        print("[warn] 该目标无自检逻辑，跳过")
        return 0

    args.engines = [e.strip() for e in args.engines.split(",")] if args.engines else None
    try:
        args.config_json = json.loads(args.config_json)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"[err] --config-json 不是合法 JSON: {exc}") from exc

    api = ApiClient(args.api_url)
    if args.target == "mini":
        result = run_mini(api, args)
    elif args.target == "owasp-subset":
        result = run_owasp_subset(api, args)
    elif args.target == "reposvul":
        result = run_reposvul(api, args)
    else:
        result = run_exploratory(api, args.target, args)

    out_dir = RESULTS_DIR / f"{args.tag}_{args.target}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "report.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[report] 已写出 {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
