# scoring-v2.0 评分协议（MERO-20 阶段 0）

冻结基线 B 的评分口径。实现：`benchmarks/eval/scoring_v2.py`；重算工具：`benchmarks/eval/recalibrate_v2.py`；
回归测试：`benchmarks/tests/test_scoring_v2.py`（14 条，含正反例）。
本协议为**离线协议**：只消费冻结数据（`benchmarks/results/calibration/frozen/`），不调用外部 LLM。

## 0. v1 评分器的缺陷与修正对照

| v1 缺陷（run_benchmark.py） | 后果 | v2 修正 |
|---|---|---|
| `prf()` recall = finding 级 TP / (finding TP + 案例级 FN)，单位混用 | 7/50 被报成 15.7%、20/50 被报成 47.4% | 案例召回率 = 命中案例数 / 全部选定案例数（§1） |
| F1 建立在混合单位的 P/R 上 | 不可引用 | **不输出 F1**（P 告警级、R 案例级，单位不同） |
| TP 按漏洞文件去重、FP 按原始 finding 计数 | 同文件 9 条同类告警记 9 次 FP，口径不一致 | 所有告警类别统一按 (file, family) 去重（§2） |
| 类型匹配按子串 token（`_cwe_family_tokens`） | "path injection"≠"path traversal"、`auth_bypass`（下划线）≠"auth bypass"，白丢检出 | 人工核实的 (engine, vuln_type) → 机制族映射表，族相等才计 TP（§3） |
| 未知 CWE 案例（type_open）"文件命中即 TP"；`suspicious` 占位符可借 type_open 升 TP | 占位符输出被计成检出 | 未知 CWE 与无类型信号结果单列 file-hit 层，不入主召回（§4） |

## 1. 指标定义（单位统一）

- **案例召回率（主口径）** `recall_case_type = 族匹配命中案例数 / 全部选定案例数`。
  分母恒为 manifest 选定的 50 例：扫描失败、零产出、覆盖缺口一律留在分母，不因"没扫到"移出。
  报告为 `命中/50` 原始分数，比例保留三位小数。
- **弱口径 `recall_case_any_hit`**：主口径 + file-hit 层。单列展示并标注"弱口径"，不并入主召回。
- **告警精确率**（告警级，仅对**有明确族判定**的告警计算，全部按 §2 去重）：
  - `precision_alert_strict = TP / (TP + FP_cross + FP_context)`
  - `precision_alert_no_context = TP / (TP + FP_cross)`
  - untyped 告警不参与精确率分子分母，但**必须单列计数并给出审计清单**，不得静默丢弃。
- **F1：不输出。** 理由：precision 分母是告警、recall 分母是案例，单位不同，调和均值无意义。
  在具备同单位的完整 TP/FP/FN 定义之前，任何 F1 均不得进入报告。
- **函数行命中**：finding line_start 落在数据集 `function_before` 行区间内；tp_type 层与
  file-hit 层分别计数，不合并。
- **pairwise**：仅对 tp_type 案例判定。通过 = pre 族匹配命中且 post 漏洞文件无同族告警；
  报告 `通过/44` 与 v1 形状一致，另附 `post_same_family_cases` 清单。

## 2. 告警与去重协议

- **告警（alert）** = 聚类键 `(漏洞文件相对路径, 规范机制族)` 去重后的 finding 组。
  同文件同族多引擎命中合并为一条告警（engines 记录印证关系，不重复计数）。
- **类别**（每条告警恰属一类，无隐性丢弃）：
  - `TP`：漏洞文件上，finding 族 == 案例族；
  - `FP_cross`：漏洞文件上，两族皆可知且不等；
  - `FP_context`：非漏洞文件上且族可知；
  - `untyped`（漏洞文件）/ `untyped_context`（非漏洞文件）：finding 族不可解析——**永不计 TP/FP，单列审计**。
- **案例分层**（优先级从高到低）：
  1. `tp_type`：≥1 条 TP 告警；
  2. `tp_file_only`：族未知案例（§3 案例侧无映射）漏洞文件上有任何告警——单列层；
  3. `fn_vuln_file_family_mismatch` / `fn_untyped_only` / `fn_other_file` / `fn_zero`：
     FN 细分（命中文件但族不符 / 仅 untyped 命中漏洞文件 / 只报别处 / 全仓库零告警）。
- 案例级 TP 判定不因多告警叠加：一个案例只需一条 TP 告警。

## 3. 类型归一化（人工核实映射表）

**案例侧** `CWE → 机制族`（`scoring_v2.CWE_FAMILY`）：只收录机制明确的 CWE
（如 22/73→path-traversal，79→xss，502→deserialization，264/269/863→authorization，
287→authentication，400/1333→resource-exposure 族，200/532→info-exposure…）。
**刻意不映射**：CWE-20、617、668、770、203、74、59、444（机制过泛或无把握）——这些案例
全部进入 file-hit 层单列，不靠放宽映射抬分。

**finding 侧** `(engine, vuln_type) → 机制族`（`scoring_v2.FINDING_FAMILY`）：两轮 94 扫描中
实际出现的 49 个 (engine, vuln_type) 逐条人工核实（codeql 规则 ID 语义 / ast 规则语义 /
agent 输出命名）。**表外类型一律 untyped，绝不回退子串匹配**——子串匹配是 v1 两类缺陷
（token 缺口白丢检出、泛化词制造假 TP）的共同根源。

### 正反例（回归测试覆盖）

| 类型 | 判定 | 理由 |
|---|---|---|
| `codeql java/path-injection` + CWE-22 案例（CVE-2022-31194 型） | **TP（正例）** | CodeQL path-injection = 不可控路径进入文件操作，与 CWE-22 同机制；v1 词表缺 "path injection" 白丢检出 |
| `codeql java/partial-path-traversal(-from-remote)` + CWE-22 | TP（正例） | 规则名即路径穿越 |
| `agent command_injection` + CWE-22 案例 | **FP_cross（反例）** | 命令注入 ≠ 路径穿越，不得因同文件而匹配 |
| `agent auth_bypass` + CWE-287 案例（CVE-2012-4456 型） | TP（正例） | v1 token "auth bypass"（带空格）匹配不上下划线输出，属词表缺口；v2 按族相等匹配 |
| `agent path_traversal` + CWE-264 案例（CVE-2015-4082 型） | FP_cross + **审计注释** | **CWE 与补丁机制冲突：保留原标签 CWE-264**，case-audit.csv 记 `mechanism_conflict`，不改答案 |
| `agent suspicious_suspicious`（任意案例） | **untyped（反例）** | 占位符无类型信号，永不升 TP；已知族案例记 `fn_untyped_only` |
| `agent improper_input_validation` | untyped | 未指名机制，同上 |
| `codeql java/log-injection` + CWE-532 案例 | FP_cross | 日志注入（CWE-117 机制）≠ 敏感信息入日志（CWE-532）；v1 亦不匹配，维持口径 |
| `ast_engine java_reflection_class_forname` | code-injection 族 | 不可控反射加载类；两轮中均未落在 CWE-94/95 案例漏洞文件上，不产生新 TP |
| `ast_engine dangerous_subprocess_shell` + CWE-77 案例（CVE-2016-4989 型） | TP（正例） | subprocess+shell 即命令执行机制，v1 词表（command/cmd/header injection）未覆盖 |

### post 同族命中（pairwise 反例侧）

post 漏洞文件上的同族告警是**待核查信号**，不自动等同"同一缺陷未修复"（族相同不等于同一漏洞）。
族未知案例的 post 命中无法判同族，全部进 `pending_signals` 单列。

## 4. 报告分层（步骤 4 的落地）

- 文件/类型命中、函数行命中、人工确认同一缺陷**分开报告**；
  v2 的 `tp_type`（类型命中）与 `tp_file_only`（仅文件命中）两列即此分层；
  "人工确认同一缺陷"需要人工介入，本阶段不做，留待后续复核清单。
- **未知 CWE 只按文件命中单列**：12 个 type_open 案例的结果全部在 `tp_file_only` 层，
  其 v1"TP"身份在对比表中标注为计分修正（降层）。
- post 同族命中 → 待核查信号清单（`pairwise.post_same_family_cases` + CSV
  `post_same_family_labels` 列），不进主判定。

## 5. 计分修正 vs 能力变化

- 同一轮内 v1→v2 的案例层迁移 = **计分修正**（类型归一化恢复 / 未知 CWE 降层）；
- 同一 v2 口径下 baseline 轮 vs LLM 轮的差异 = **能力变化**（新增检出 / 退步 / 层间差异）；
- `comparison.reconciliation_v1_new14_to_v2_capability_delta` 给出两条账的换算：
  v2 新增 10 = v1 新增 14 − 5（降层 file-only）− 1（CVE-2016-4989 baseline 同获修正抵消）
  + 2（CVE-2012-4456、CVE-2021-34363 在 LLM 轮被计分恢复且 baseline 仍 FN）；
  v2 退步 = 1（CVE-2017-2609，两口径一致）。

## 6. 边界与未验证项

- token→费用换算**未验证**（无账单可对账；历史统一单价不再沿用）。
- token 只有扫描级聚合，无逐次 LLM 调用台账（尝试/重试粒度缺失）。
- `scan_files` 对两轮扫描为空：文件级入选/过滤原因无法还原，属阶段 1 诊断项。
- 部分 agent finding 缺 adjudication / adversarial_verification 元数据（数量见冻结数据统计）；
  辩论对检出的贡献在本轮数据下**无法单独归因**。
- 本协议只重算既有扫描的评分，不产生任何新扫描或新告警；
  阶段 1/2 的改进是否提升检出，须以本协议在彼时重新计算为准。
