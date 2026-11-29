#!/usr/bin/env python3
"""scoring-v2.0：MERO-20 阶段 0 的离线评分协议（不调用外部 LLM、不依赖网络）。

v1 评分器（run_benchmark.prf）的缺陷，本模块逐一修正：

1. 单位混用：v1 recall = finding 级 TP / (finding 级 TP + 案例级 FN)，分子
   分母单位不一致（50 例基线被写成 15.7% 而非 14%）；F1 建立在混合单位的
   P/R 上不可引用。v2 只输出案例级召回率（命中案例数/全部选定案例数）与
   告警级精确率（去重告警），两者单位不同，明确不输出 F1。
2. FP 未去重：v1 的 TP 按漏洞文件去重，而 fp_cross/fp_context 按原始
   finding 计数（同一文件 9 条同类告警记 9 次），口径不一致。v2 对所有
   告警类别统一按 (file, family) 去重。
3. 类型匹配靠子串 token：CWE-22 的 token 表不含 "path injection"，codeql
   在漏洞文件上的 path-injection 告警两轮都被记成跨族 FP（CVE-2022-31194）。
   v2 用人工核实的 (engine, vuln_type) → 机制族映射表（见
   FINDING_FAMILY / scoring_protocol_v2.md 的正反例），族相等才计 TP。
4. 泛型输出升级成 TP：v1 对未知 CWE 案例（type_open）按"文件命中即 TP"。
   v2 把这类结果单列为 file_hit 层（含未映射 CWE 与无类型信号的 finding），
   不并入主召回（不能靠改名/占位符升级成 TP）。

协议要点（详细定义见 scoring_protocol_v2.md）：
- 案例分层：tp_type（族匹配命中）> tp_file_only（仅文件命中，单列）> fn
  （fn_zero / fn_vuln_file_family_mismatch / fn_untyped_only / fn_other_file）。
- 告警去重：key = (file, family)；family 不可解析的 finding 按
  (file, "untyped:<vuln_type>") 聚类，永不计 TP/FP，单列审计。
- 精确率只在"有明确族判定"的告警上计算（strict 含上下文 FP，no-context 不含）。
- pairwise 只对 tp_type 案例判定；其余案例的 post 命中作为待核查信号单列。
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

PROTOCOL_VERSION = "scoring-v2.0"

# --------------------------------------------------------------------------- 机制族（人工核实的规范族集合）
F_SQL = "sql-injection"
F_CMD = "command-injection"
F_CODE = "code-injection"
F_SSRF = "ssrf"
F_CRYPTO = "weak-crypto"
F_XSS = "xss"
F_XXE = "xxe"
F_DESER = "deserialization"
F_PATH = "path-traversal"
F_REDIRECT = "open-redirect"
F_DOS = "resource-exhaustion"
F_AUTHN = "authentication"
F_AUTHZ = "authorization"
F_INFO = "info-exposure"
F_SESSION = "session-cookie"
F_HEADER = "header-injection"
F_TLS = "cert-tls"
F_CSRF = "csrf-cors"
F_MEMORY = "memory-safety"
F_RACE = "race"
F_FILEPERM = "file-permissions"
F_LOGINJ = "log-injection"
F_INPUTVAL = "input-validation"
F_TERESC = "terminal-escape"

# --------------------------------------------------------------------------- 案例侧：CWE → 机制族
# 只收录有把握的映射；未收录的 CWE（如 CWE-20/617/668/770/203/74/59/444）保持
# 族未知（None），其案例结果进入 file_hit 层单列，不靠放宽映射抬分。
CWE_FAMILY: dict[int, str] = {
    79: F_XSS,
    89: F_SQL,
    78: F_CMD,
    77: F_CMD,
    94: F_CODE,
    95: F_CODE,
    918: F_SSRF,
    22: F_PATH,
    73: F_PATH,
    502: F_DESER,
    611: F_XXE,
    327: F_CRYPTO,
    328: F_CRYPTO,
    326: F_CRYPTO,
    329: F_CRYPTO,
    310: F_CRYPTO,
    330: F_CRYPTO,
    340: F_DOS,
    400: F_DOS,
    1333: F_DOS,
    601: F_REDIRECT,
    287: F_AUTHN,
    290: F_AUTHN,
    306: F_AUTHN,
    305: F_AUTHN,
    264: F_AUTHZ,
    269: F_AUTHZ,
    270: F_AUTHZ,
    284: F_AUTHZ,
    285: F_AUTHZ,
    281: F_AUTHZ,
    862: F_AUTHZ,
    863: F_AUTHZ,
    639: F_AUTHZ,
    200: F_INFO,
    209: F_INFO,
    213: F_INFO,
    532: F_INFO,
    295: F_TLS,
    347: F_TLS,
    352: F_CSRF,
    346: F_CSRF,
    125: F_MEMORY,
    119: F_MEMORY,
    120: F_MEMORY,
    787: F_MEMORY,
    476: F_MEMORY,
    361: F_RACE,
    362: F_RACE,
    190: F_INPUTVAL,
    613: F_SESSION,
    614: F_SESSION,
}

# --------------------------------------------------------------------------- finding 侧：(engine, vuln_type) → 机制族
# 表来源：两轮 prop/prop-llm 94 扫描中实际出现的 49 个 (engine, vuln_type)
# 逐条人工核实（依据 CodeQL 规则语义 / ast 规则语义 / agent vuln_type 命名），
# 正反例见 scoring_protocol_v2.md。表外类型一律返回 None（untyped，单列审计），
# 绝不回退到子串匹配——那是 v1 token 缺口与泛化误报的共同根源。
FINDING_FAMILY: dict[tuple[str, str], str] = {
    # codeql（vuln_type 即规则 ID，如 java/path-injection）
    ("codeql", "java/path-injection"): F_PATH,
    ("codeql", "java/partial-path-traversal"): F_PATH,
    ("codeql", "java/partial-path-traversal-from-remote"): F_PATH,
    ("codeql", "py/path-injection"): F_PATH,
    ("codeql", "py/reflective-xss"): F_XSS,
    ("codeql", "java/potentially-weak-cryptographic-algorithm"): F_CRYPTO,
    ("codeql", "java/insufficient-key-size"): F_CRYPTO,
    ("codeql", "py/incomplete-url-substring-sanitization"): F_SSRF,
    ("codeql", "py/incomplete-hostname-regexp"): F_SSRF,
    ("codeql", "py/url-redirection"): F_REDIRECT,
    ("codeql", "java/unvalidated-url-redirection"): F_REDIRECT,
    ("codeql", "py/redos"): F_DOS,
    ("codeql", "java/toctou-race-condition"): F_RACE,
    ("codeql", "py/stack-trace-exposure"): F_INFO,
    ("codeql", "py/clear-text-logging-sensitive-data"): F_INFO,
    ("codeql", "java/local-temp-file-or-directory-information-disclosure"): F_INFO,
    ("codeql", "java/log-injection"): F_LOGINJ,
    ("codeql", "py/overly-permissive-file"): F_FILEPERM,
    ("codeql", "py/cookie-injection"): F_HEADER,
    ("codeql", "py/overly-large-range"): F_INPUTVAL,
    ("codeql", "java/insecure-cookie"): F_SESSION,
    ("codeql", "java/http-response-splitting"): F_HEADER,
    # ast_engine
    ("ast_engine", "java_reflection_class_forname"): F_CODE,
    ("ast_engine", "dangerous_os_system"): F_CMD,
    ("ast_engine", "dangerous_subprocess_shell"): F_CMD,
    ("ast_engine", "dangerous_exec"): F_CODE,
    ("ast_engine", "django_render_xss"): F_XSS,
    ("ast_engine", "django_extra_raw_sql"): F_SQL,
    ("ast_engine", "weak_crypto_sha1"): F_CRYPTO,
    ("ast_engine", "weak_crypto_md5"): F_CRYPTO,
    # agent（vuln_type 为 agent 规范化输出）
    ("agent", "sql_injection"): F_SQL,
    ("agent", "command_injection"): F_CMD,
    ("agent", "code_injection"): F_CODE,
    ("agent", "ssrf"): F_SSRF,
    ("agent", "xss"): F_XSS,
    ("agent", "xxe"): F_XXE,
    ("agent", "deserialization"): F_DESER,
    ("agent", "path_traversal"): F_PATH,
    ("agent", "open_redirect"): F_REDIRECT,
    ("agent", "info_disclosure"): F_INFO,
    ("agent", "auth_bypass"): F_AUTHN,
    ("agent", "out_of_bounds"): F_MEMORY,
    ("agent", "out_of_bounds_access"): F_MEMORY,
    ("agent", "xml_bomb_dos"): F_DOS,
    ("agent", "denial_of_service"): F_DOS,
    ("agent", "host_header_poisoning"): F_HEADER,
    ("agent", "header_spoofing"): F_HEADER,
    ("agent", "terminal_escape_injection"): F_TERESC,
    # 刻意不映射（返回 None）：占位符/无机制信号，不能靠它升级成 TP
    #   ("agent", "suspicious_suspicious")          → None
    #   ("agent", "improper_input_validation")      → None
}


def case_family(cwe_num: int | None) -> str | None:
    """案例 CWE → 规范机制族；未收录返回 None（族未知，file_hit 层单列）。"""
    if cwe_num is None:
        return None
    return CWE_FAMILY.get(int(cwe_num))


def finding_family(engine: str, vuln_type: str) -> str | None:
    """(engine, vuln_type) → 规范机制族；表外类型返回 None（untyped）。"""
    return FINDING_FAMILY.get((str(engine or "").strip(), str(vuln_type or "").strip()))


# --------------------------------------------------------------------------- 告警聚类与案例判定
def norm_path(p: str | None) -> str:
    return (p or "").replace("\\", "/").strip("/").lower()


def on_vuln_file(f: dict, case: dict) -> str | None:
    """finding 是否落在案例漏洞文件上（与 v1 相同的后缀匹配语义）。"""
    fp = norm_path(f.get("file_path"))
    if not fp:
        return None
    for vf in case["vuln_files"]:
        vfn = norm_path(vf["file"] if isinstance(vf, dict) else vf)
        if fp == vfn or fp.endswith("/" + vfn):
            return vf["file"] if isinstance(vf, dict) else vf
    return None


def _func_span(rec: dict | None, file_name: str) -> tuple[int, int] | None:
    """漏洞函数在 code_before 中的行区间（附加指标，与 v1 _func_span 同语义）。"""
    if not rec:
        return None
    for det in rec.get("details") or []:
        if norm_path(det.get("file_name") or "") != norm_path(file_name):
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


@dataclass
class Alert:
    """去重后的告警：key = (file, family_label)。family 不可解析时 label 带 untyped 前缀。"""

    file: str
    family: str | None
    vuln_type: str
    engines: set = field(default_factory=set)
    finding_ids: list = field(default_factory=list)
    lines: list = field(default_factory=list)
    func_hit: bool = False

    @property
    def label(self) -> str:
        return self.family if self.family else f"untyped:{self.vuln_type}"

    def add(self, f: dict, span: tuple[int, int] | None) -> None:
        self.engines.add(f.get("engine"))
        self.finding_ids.append(f.get("id"))
        line = f.get("line_start")
        if line is not None:
            self.lines.append(int(line))
            if span and span[0] <= int(line) <= span[1]:
                self.func_hit = True


def _cluster(findings: list[dict], case: dict, rec: dict | None) -> dict[str, Alert]:
    """按 (file, family_label) 聚类 finding；返回 {label: Alert}。"""
    clusters: dict[str, Alert] = {}
    for f in findings:
        vf = on_vuln_file(f, case)
        fam = finding_family(f.get("engine"), f.get("vuln_type"))
        label = f"{norm_path(vf or f.get('file_path'))}|{fam if fam else 'untyped:' + str(f.get('vuln_type'))}"
        if label not in clusters:
            span = _func_span(rec, vf) if vf else None
            clusters[label] = Alert(
                file=vf or f.get("file_path"), family=fam, vuln_type=str(f.get("vuln_type"))
            )
        clusters[label].add(f, span)
    return clusters


@dataclass
class PreVerdict:
    """pre 扫描判定结果（分层，全部显式计数，无隐性丢弃）。"""

    case_id: str
    family: str | None
    tp_alerts: list[Alert] = field(default_factory=list)          # 漏洞文件 + 族匹配
    file_only_alerts: list[Alert] = field(default_factory=list)  # 漏洞文件 + 族未知案例的命中（单列层）
    fp_cross_alerts: list[Alert] = field(default_factory=list)   # 漏洞文件 + 族不匹配
    fp_context_alerts: list[Alert] = field(default_factory=list) # 非漏洞文件 + 族可解析
    untyped_alerts: list[Alert] = field(default_factory=list)    # 漏洞文件 + 类型不可解析
    untyped_context: list[Alert] = field(default_factory=list)   # 非漏洞文件 + 类型不可解析
    total_findings: int = 0

    @property
    def cls(self) -> str:
        if self.tp_alerts:
            return "tp_type"
        if self.file_only_alerts:
            return "tp_file_only"
        # 已知族案例：有明确族不匹配告警优先于仅 untyped（typed 证据优先分类）
        if self.fp_cross_alerts:
            return "fn_vuln_file_family_mismatch"
        if self.untyped_alerts:
            return "fn_untyped_only"
        if self.untyped_context or self.fp_context_alerts:
            return "fn_other_file"
        return "fn_zero"

    @property
    def func_hit(self) -> bool:
        return any(a.func_hit for a in self.tp_alerts)

    @property
    def func_hit_file_only(self) -> bool:
        return any(a.func_hit for a in self.file_only_alerts)


def classify_pre(findings: list[dict], case: dict, rec: dict | None = None) -> PreVerdict:
    """pre-patch findings → 分层判定。

    已知族案例：族匹配 → tp_alerts；族不匹配 → fp_cross；不可解析 → untyped。
    族未知案例（如 CWE-20/617）：漏洞文件上的任何告警（含 untyped）进
    file_only_alerts 单列层——按步骤 4“未知 CWE 只按文件命中单列”。
    """
    fam = case_family(case.get("cwe_num"))
    v = PreVerdict(case_id=case["cve_id"], family=fam, total_findings=len(findings))
    for a in _cluster(findings, case, rec).values():
        if a.file and on_vuln_file({"file_path": str(a.file)}, case):
            if fam is None:
                v.file_only_alerts.append(a)
            elif a.family == fam:
                v.tp_alerts.append(a)
            elif a.family is None:
                v.untyped_alerts.append(a)
            else:
                v.fp_cross_alerts.append(a)
        elif a.family is None:
            v.untyped_context.append(a)
        else:
            v.fp_context_alerts.append(a)
    return v


@dataclass
class PostVerdict:
    """post 扫描判定：同族告警（待核查信号，不自动等同同一缺陷误报）。"""

    case_id: str
    family: str | None
    same_family_alerts: list[Alert] = field(default_factory=list)   # 族匹配 → 破坏 pairwise 的信号
    other_family_alerts: list[Alert] = field(default_factory=list)  # 异族软信号
    untyped_alerts: list[Alert] = field(default_factory=list)
    pending_signals: list[Alert] = field(default_factory=list)      # 族未知案例的任何漏洞文件命中
    total_findings: int = 0

    @property
    def has_same_family(self) -> bool:
        return bool(self.same_family_alerts)


def classify_post(findings: list[dict], case: dict) -> PostVerdict:
    fam = case_family(case.get("cwe_num"))
    v = PostVerdict(case_id=case["cve_id"], family=fam, total_findings=len(findings))
    for a in _cluster(findings, case, None).values():
        if a.file and on_vuln_file({"file_path": str(a.file)}, case):
            if fam is None:
                v.pending_signals.append(a)
            elif a.family == fam:
                v.same_family_alerts.append(a)
            elif a.family is None:
                v.untyped_alerts.append(a)
            else:
                v.other_family_alerts.append(a)
    return v


# --------------------------------------------------------------------------- 汇总指标（无 F1）
def summarize_round(verdicts: list[PreVerdict], posts: dict[str, PostVerdict], n_selected: int) -> dict:
    """两轮统一口径汇总。

    - recall_case_type：族匹配命中案例 / 全部选定案例（扫描失败、覆盖缺口留在分母）。
    - recall_case_any_hit：加文件命中层的弱口径，单列不并入主召回。
    - precision_alert_*：去重告警级；仅对有明确族判定的告警计算。
    - 不输出 F1：P 是告警级、R 是案例级，单位不同（协议明确禁止）。
    """
    tp_type = [v for v in verdicts if v.cls == "tp_type"]
    file_only = [v for v in verdicts if v.cls == "tp_file_only"]
    tp_a = sum(len(v.tp_alerts) for v in verdicts)
    fp_cross = sum(len(v.fp_cross_alerts) for v in verdicts)
    fp_ctx = sum(len(v.fp_context_alerts) for v in verdicts)
    untyped = sum(len(v.untyped_alerts) + len(v.untyped_context) for v in verdicts)

    pairable = [v for v in verdicts if v.case_id in posts]
    passed = [
        v
        for v in pairable
        if v.cls == "tp_type" and not posts[v.case_id].has_same_family
    ]
    same_family_cases = [v.case_id for v in pairable if posts[v.case_id].has_same_family]

    fn_kinds = defaultdict(list)
    for v in verdicts:
        if v.cls.startswith("fn_"):
            fn_kinds[v.cls].append(v.case_id)

    return {
        "selected_cases": n_selected,
        "recall_case_type": {
            "hit": len(tp_type),
            "total": n_selected,
            "ratio": round(len(tp_type) / n_selected, 3) if n_selected else None,
        },
        "recall_case_any_hit": {
            "hit": len(tp_type) + len(file_only),
            "total": n_selected,
            "ratio": round((len(tp_type) + len(file_only)) / n_selected, 3) if n_selected else None,
            "note": "弱口径：含仅文件命中层，非主召回",
        },
        "alerts_deduped": {
            "tp": tp_a,
            "fp_cross": fp_cross,
            "fp_context": fp_ctx,
            "untyped_separate": untyped,
        },
        "precision_alert_strict": round(tp_a / (tp_a + fp_cross + fp_ctx), 3) if tp_a + fp_cross + fp_ctx else None,
        "precision_alert_no_context": round(tp_a / (tp_a + fp_cross), 3) if tp_a + fp_cross else None,
        "f1": None,
        "f1_note": "不输出：precision 为告警级、recall 为案例级，单位不同",
        "case_classes": {
            "tp_type": len(tp_type),
            "tp_file_only": len(file_only),
            "fn_zero": len(fn_kinds["fn_zero"]),
            "fn_vuln_file_family_mismatch": len(fn_kinds["fn_vuln_file_family_mismatch"]),
            "fn_untyped_only": len(fn_kinds["fn_untyped_only"]),
            "fn_other_file": len(fn_kinds["fn_other_file"]),
        },
        "pairwise": {
            "pairable": len(pairable),
            "passed": len(passed),
            "accuracy_v1_style": round(len(passed) / len(pairable), 3) if pairable else None,
            "post_same_family_cases": same_family_cases,
        },
        "function_hit": {
            "of_tp_type_cases": sum(1 for v in tp_type if v.func_hit),
            "tp_type_cases": len(tp_type),
        },
        "fn_detail": {k: v for k, v in fn_kinds.items()},
    }
