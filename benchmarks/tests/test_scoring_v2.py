#!/usr/bin/env python3
"""scoring-v2.0 协议回归测试（MERO-20 阶段 0）。

覆盖评分协议的关键不变量与两轮实验里实际踩到的缺陷：
- 单位统一：案例召回率分母恒为全部选定案例（扫描失败不离开分母）。
- 族映射正反例：path-injection→path 族（CVE-2022-31194 正例）、
  command-injection 不得匹配 CWE-22（反例）、占位符 suspicious 不得升级 TP。
- 告警去重：(file, family) 键，同文件 9 条同类 finding 只记 1 条告警。
- 分层：未知 CWE 案例文件命中单列 tp_file_only，不进主召回。
- pairwise 只对 tp_type 判定；post 同族告警破坏 pairwise。
- 精确率只计有明确族判定的告警；F1 恒为 None。

运行：.venv/bin/python -m pytest benchmarks/tests/test_scoring_v2.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))

import scoring_v2 as s2  # noqa: E402


def _f(fid, engine, vuln_type, path, line=None, title=""):
    return {"id": fid, "engine": engine, "vuln_type": vuln_type,
            "file_path": path, "line_start": line, "title": title}


CASE_CWE22 = {
    "cve_id": "CVE-2022-31194", "cwe": "CWE-22", "cwe_num": 22, "language": "java",
    "vuln_files": [{"file": "app/Controller.java"}],
}


# --------------------------------------------------------------------------- 族映射正反例
def test_path_injection_maps_to_path_family():
    """正例：codeql path-injection（rule ID）→ path-traversal 族，CVE-2022-31194 类匹配。"""
    assert s2.finding_family("codeql", "java/path-injection") == s2.F_PATH
    assert s2.finding_family("codeql", "java/partial-path-traversal-from-remote") == s2.F_PATH
    assert s2.case_family(22) == s2.F_PATH


def test_command_injection_not_matching_cwe22():
    """反例：command-injection 告警不得匹配 CWE-22 案例（跨族 FP，不因泛化词误配）。"""
    v = s2.classify_pre(
        [_f(1, "codeql", "java/path-injection", "app/Controller.java", 10),
         _f(2, "agent", "command_injection", "app/Controller.java", 20)],
        CASE_CWE22,
    )
    assert len(v.tp_alerts) == 1
    assert v.tp_alerts[0].family == s2.F_PATH
    assert len(v.fp_cross_alerts) == 1
    assert v.fp_cross_alerts[0].family == s2.F_CMD
    assert v.cls == "tp_type"


def test_placeholder_suspicious_never_tp():
    """反例：suspicious 占位符无类型信号——已知族案例记 fn_untyped_only，不得记 TP。"""
    case = dict(CASE_CWE22)
    v = s2.classify_pre([_f(1, "agent", "suspicious_suspicious", "app/Controller.java", 5)], case)
    assert v.tp_alerts == []
    assert v.cls == "fn_untyped_only"
    assert s2.finding_family("agent", "suspicious_suspicious") is None


def test_unknown_cwe_case_goes_to_file_hit_tier():
    """分层：未知 CWE（如 CWE-20）案例漏洞文件命中 → tp_file_only 单列，不进主召回。"""
    case = {"cve_id": "CVE-X", "cwe": "CWE-20", "cwe_num": 20,
            "vuln_files": [{"file": "m.py"}]}
    v = s2.classify_pre([_f(1, "codeql", "py/overly-permissive-file", "m.py", 3)], case)
    assert v.cls == "tp_file_only"
    assert v.family is None


def test_mechanism_conflict_keeps_case_label():
    """CVE-2015-4082 型冲突：CWE-264 案例上 agent 报 path_traversal → 跨族 FP + 原标签保留。"""
    case = {"cve_id": "CVE-2015-4082", "cwe": "CWE-264", "cwe_num": 264,
            "vuln_files": [{"file": "a.py"}]}
    v = s2.classify_pre([_f(1, "agent", "path_traversal", "a.py", 1)], case)
    assert v.cls == "fn_vuln_file_family_mismatch"
    assert v.family == s2.F_AUTHZ  # 案例侧标签族不因 finding 机制改写


# --------------------------------------------------------------------------- 去重与计数
def test_dedup_same_file_same_family():
    """去重协议：同文件同族 9 条 finding → 1 条告警（v1 记 9 次 fp_cross 的缺陷）。"""
    findings = [_f(i, "codeql", "java/path-injection", "app/Controller.java", 100 + i) for i in range(9)]
    v = s2.classify_pre(findings, CASE_CWE22)
    assert len(v.tp_alerts) == 1
    assert v.tp_alerts[0].finding_ids == list(range(9))
    assert v.tp_alerts[0].engines == {"codeql"}


def test_different_files_same_family_are_separate_alerts():
    case2 = dict(CASE_CWE22, vuln_files=[{"file": "app/Controller.java"}, {"file": "app/Util.java"}])
    findings = [_f(1, "codeql", "java/path-injection", "app/Controller.java", 1),
                _f(2, "codeql", "java/path-injection", "app/Util.java", 2),
                _f(3, "agent", "path_traversal", "app/Controller.java", 3)]
    v = s2.classify_pre(findings, case2)
    assert len(v.tp_alerts) == 2  # 两个漏洞文件各一条；agent+codeql 同文件同族合并（多引擎印证）
    by_file = {a.file: a for a in v.tp_alerts}
    assert "agent" in by_file["app/Controller.java"].engines
    assert "codeql" in by_file["app/Controller.java"].engines


def test_context_fp_and_absolute_stage_path():
    """非漏洞文件 → fp_context；ast 绝对路径（暂存目录）仍按后缀命中漏洞文件。"""
    findings = [
        _f(1, "codeql", "java/log-injection", "else/Util.java", 1),
    ]
    v = s2.classify_pre(findings, CASE_CWE22)
    assert len(v.fp_context_alerts) == 1
    assert v.tp_alerts == []


def test_reflection_on_path_case_is_cross_family():
    findings = [_f(2, "ast_engine", "java_reflection_class_forname",
                   "/opt/x/stage/CVE-2022-31194/pre/app/Controller.java", 1494)]
    v = s2.classify_pre(findings, CASE_CWE22)
    assert v.cls == "fn_vuln_file_family_mismatch"
    assert v.fp_cross_alerts[0].family == s2.F_CODE


# --------------------------------------------------------------------------- 案例分层与 FN 细分
def test_fn_zero_vs_other_file():
    case = dict(CASE_CWE22)
    assert s2.classify_pre([], case).cls == "fn_zero"
    v = s2.classify_pre([_f(1, "codeql", "py/redos", "else/other.py", 1)], case)
    assert v.cls == "fn_other_file"


def test_failed_scan_stays_in_denominator():
    """扫描失败/零产出案例留在主分母：summarize 按传入的全部 verdict 计算召回。"""
    verdicts = [s2.classify_pre([], CASE_CWE22)]  # 该例零产出 → fn_zero
    summ = s2.summarize_round(verdicts, {}, n_selected=50)
    assert summ["recall_case_type"]["total"] == 50
    assert summ["recall_case_type"]["hit"] == 0
    assert summ["recall_case_type"]["ratio"] == 0.0


# --------------------------------------------------------------------------- pairwise 与汇总
def test_pairwise_only_for_tp_type_and_broken_by_same_family_post():
    case = CASE_CWE22
    verdict = s2.classify_pre([_f(1, "codeql", "java/path-injection", "app/Controller.java", 1)], case)
    post_pass = s2.classify_post([], case)
    post_fail = s2.classify_post(
        [_f(9, "codeql", "java/partial-path-traversal", "app/Controller.java", 5)], case)
    assert post_fail.has_same_family
    summ_ok = s2.summarize_round([verdict], {"CVE-2022-31194": post_pass}, 50)
    assert summ_ok["pairwise"]["passed"] == 1
    summ_bad = s2.summarize_round([verdict], {"CVE-2022-31194": post_fail}, 50)
    assert summ_bad["pairwise"]["passed"] == 0
    assert summ_bad["pairwise"]["post_same_family_cases"] == ["CVE-2022-31194"]
    # file_only 层案例不参与 pairwise
    case20 = {"cve_id": "CVE-Y", "cwe": "CWE-20", "cwe_num": 20, "vuln_files": [{"file": "m.py"}]}
    v20 = s2.classify_pre([_f(1, "codeql", "py/overly-permissive-file", "m.py", 3)], case20)
    summ20 = s2.summarize_round([v20], {"CVE-Y": post_pass}, 50)
    assert summ20["pairwise"]["passed"] == 0  # tp_file_only 不计 pairwise 通过


def test_precision_and_no_f1():
    verdicts = [
        s2.classify_pre([_f(1, "codeql", "java/path-injection", "app/Controller.java", 1)], CASE_CWE22),
        s2.classify_pre([_f(2, "codeql", "java/log-injection", "app/Controller.java", 2)], dict(CASE_CWE22, cve_id="B")),
        s2.classify_pre([_f(3, "codeql", "py/redos", "else/x.py", 3)], dict(CASE_CWE22, cve_id="C")),
        s2.classify_pre([_f(4, "agent", "suspicious_suspicious", "else/y.py", 4)], dict(CASE_CWE22, cve_id="D")),
    ]
    summ = s2.summarize_round(verdicts, {}, 50)
    a = summ["alerts_deduped"]
    assert a["tp"] == 1 and a["fp_cross"] == 1 and a["fp_context"] == 1
    assert a["untyped_separate"] == 1  # suspicious 不进精确率，也不消失
    assert summ["precision_alert_strict"] == round(1 / 3, 3)
    assert summ["precision_alert_no_context"] == 0.5
    assert summ["f1"] is None and "不输出" in summ["f1_note"]


def test_unknown_cwe_excluded_from_main_recall_but_counted():
    case20 = {"cve_id": "CVE-Y", "cwe": "CWE-20", "cwe_num": 20, "vuln_files": [{"file": "m.py"}]}
    verdicts = [s2.classify_pre([_f(1, "agent", "path_traversal", "app/Controller.java", 1)], CASE_CWE22),
                s2.classify_pre([_f(2, "agent", "suspicious_suspicious", "m.py", 1)], case20)]
    summ = s2.summarize_round(verdicts, {}, 2)
    assert summ["case_classes"]["tp_type"] == 1
    assert summ["case_classes"]["tp_file_only"] == 1
    assert summ["recall_case_type"]["hit"] == 1
    assert summ["recall_case_any_hit"]["hit"] == 2


if __name__ == "__main__":
    raise SystemExit(__doc__)
