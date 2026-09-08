# DeepVuln 全项目深度审查报告

> **日期**: 2026-09-08
> **审查对象**: master @ `adbdd0f`（工作树干净）
> **审查方式**: 6 个并行深查通道（L3 引擎 / 裁决链路 / L1+编排 / Web 平台安全 / 规则与提示词 / 基准方法论）+ 关键声明人工复核（9 项 P0/P1 全部独立验证属实）+ 全量测试运行
> **代码规模**: src 约 11.7 万行 Python（L3 占 6.6 万 / L1 占 2.7 万 / web 1.6 万 / core 0.7 万），测试 188 文件 6.0 万行
> **测试现状**: 3220 passed / 1 failed（过时断言：`test_concurrency.py` 期望默认并发 5，代码已改 10）/ 6 skipped

---

## 1. 执行摘要

**总体判断：这是一个"裁决层设计出色、检测地基偏薄、工程收尾留有大量断点"的系统。**

项目的核心卖点——「可利用性优先裁决 + 证据门」——在**打分层**的实现是真实且相当扎实的（confirming/supporting 证据分档、攻击面只算标签、`dataflow_backed` 防伪造结构化标志都是确定性代码）；但在**裁决与落库的最后一公里**存在一个 P0：旗舰状态 `exploitable` 在持久化映射表中缺失，最终落库为 `pending`。叠加对抗辩论默认关闭、LLM 兜底可单票产出 EXPLOITABLE，"EXPLOITABLE 必须有数据流级证据"这个承诺目前**靠约定而不是靠代码保证**。

**检测能力的真实构成**（一个必须直面的事实）：系统的实际检测智力 = **Semgrep registry auto 配置 + CodeQL 官方 security-extended 套件 + LLM 提示词 + 多轮裁决**。自建规则资产仅 28 条且约一半有误报缺陷；约 12,000 行 WooYun 实战知识库是零引用的死库；8 生态依赖扫描（SCA）+ CVE 情报库整体未接入流水线。**项目在"检测知识"上自建的投入大部分没有生效。**

**平台自身安全**（它处理不可信代码，本身就是攻击目标）存在 3 条已验证的高危路径：恶意构建脚本在 worker 上 RCE（架构性）、`source_type=zip` 路径校验旁路导致扫描平台自身目录并经报告外泄密钥（一行类型判断的事）、默认管理员 `admin/deepvuln` + 限流默认关闭。

**基准可信度**：F1 0.750 度量的是"9 个自建教科书靶场上的单次成绩"；README 进度表混合了新旧两种匹配器口径；同配置波动带 ±1 条 FP ≈ ±3 个 F1 点，跨 run 差异大多在噪声带内。

### 十大关键发现（按严重度排序，均已人工验证）

| # | 级别 | 发现 | 位置 |
|---|------|------|------|
| 1 | P0 | 恶意仓库构建 = worker 任意代码执行（mvnw/gradlew/pip install；executor 对复合命令还有 shell 回退） | `build/builders/java.py:306,376`、`build/executor.py:195-217` |
| 2 | P0 | `source_type=zip` + 非 .zip 路径完全绕过路径校验 → 扫描平台任意目录，agent 可读 `.env` 并经报告回显 | `schemas.py`（validator 只管 local/git）+ `scan_orchestrator.py:2473-2474` else 分支 |
| 3 | P0 | 裁决终态 `exploitable` 在 `_derive_finding_status` 映射表缺失 → 旗舰 finding 落库为 pending | `scan_orchestrator.py:2352-2358` vs `adjudication.py:57` |
| 4 | P0 | LLM 去重响应漏列索引 → 未被分组的 finding 静默消失（真阳性无声蒸发通道） | `deduplicator.py:1158-1241`（`keep` 只收分组幸存者，无覆盖校验） |
| 5 | P0 | 攻击面框架缺口 + Gate 把"报告在但为空"当高置信负证据 → Django 等框架整类漏洞被门控清除 | `http_detector.py:1081-1095`（无 Django）+ `applicability_gate.py:433-447` |
| 6 | P0 | SCA 子系统（8 生态 CompositeScanner + CVE 情报库）零接入扫描流水线 | `dependency_scanner/base_scanner.py`（全库唯一引用是定义处） |
| 7 | P0 | WooYun 12,058 行实战知识库 + 4 份业务逻辑方法论 = 零生产引用死库 | `methodology/wooyun/`（grep 验证无引用） |
| 8 | P1 | LLM 兜底可越过证据门直出 EXPLOITABLE，且对抗辩论默认关闭、override 层不查 `dataflow_backed` | `round_four.py:980-1007` + `scan_orchestrator.py:2017` + `adjudication.py` Rule 3 |
| 9 | P1 | CPG 证据挂接行号解析 bug：`int(parts[2])` 取的是文件路径，行号匹配恒失败 → finding 挂到无关"数据流证据" | `opencode_agent.py:1564-1577`（真实格式 `cpg:ast:{file}:{line}:{type}`，应为 parts[3]） |
| 10 | P1 | `.env`（含真实 API key/JWT secret/admin 密码注释）会被 `COPY . /app` 打进 Docker 镜像 | `.dockerignore` 无 `.env` 条目 |

---

## 2. 检测有效性评估（核心章节）

### 2.1 一个前提判断：系统的检测智力在哪里

按实际生效的代码路径（而非 README 宣称）梳理，当前检测能力构成：

| 层 | 生效的 | 未生效/名存实亡的 |
|----|--------|------------------|
| 静态规则 | Semgrep `--config auto`（registry 官方包）；CodeQL `*-security-extended`（官方套件） | 本地 `rules/semgrep/` 5 条精标规则（零接入）；`rules_sets` 参数全部折叠为 auto（安慰剂）；CodeQL 自定义 .ql（官方查询子集，SQLi 一类）；`severity_overrides`/`excluded_queries`/`min_confidence` 三处死配置 |
| AST/图 | tree-sitter 24 条 ast_query 规则（检测面极窄，与 semgrep 高度重叠）；CPG 攻击路径（入口→sink BFS） | rust parser 注册但零规则；php 有 sink 库无规则；AttackPath confidence 公式装饰性（几乎恒 ~1.0） |
| LLM | 单文件审计 prompt（置信度锚定表是教科书级）；AgentSession 六工具会话；logic_vuln 三要素证据契约（解析层强制，最佳反幻觉实践） | WooYun 知识库（死）；VULNERABILITY_PATTERNS 只 7 类（15 类清单中 xxe/hardcoded_secrets/idor/auth_bypass 有条目无 patterns）；基础层与增强层报告倾向指令相互矛盾 |
| 情报 | L1 攻击面（AST+regex+LLM 兜底）；TaskPlanner；ApplicabilityGate | SCA/CVE 全子系统（死）；CLI/WebSocket 入口类型无探测器来源；`auth_required` 无任何探测器置 True |

**结论：这不是"自建规则库 + 多引擎"系统，实际是"官方规则 + 提示词 + 裁决"系统。** 这个架构本身成立（裁决层是真正的差异化资产），但大量自建投入（WooYun、SCA、本地 semgrep 规则、CodeQL 自定义查询、CodeQL config.yaml）没有产生任何检测价值。

### 2.2 能力断点清单（写好了但没接上）

这部分是**投入产出比最高**的改进方向——不是写新代码，而是把已有资产接上线：

1. **SCA → 流水线**：`CompositeScanner.scan` + `IntelService.search_cves_by_package` 产出入 `scan_results["dependency"]`。数据（NVD/OSV/GHSA/KEV/ExploitDB/PoC SQLite 库、版本区间匹配）都是现成的。
2. **WooYun → 提示词**：每类提炼 TOP 参数名 + 绕过技巧注入 `get_vulnerability_patterns_prompt`，或按 `vulnerability_focus` 选择性注入。对照组：`adversarial.py:16-22` 已实践"生成时注入策略库"并明确批评了 append-after-generation 反模式——作者知道正确做法，methodology 层正是死在这个反模式上。
3. **本地 semgrep 规则 → 主路径**：与 auto 并列传 `--config rules/semgrep/<lang>`。
4. **完整裁决链 → 生产路径**：`adjudication.adjudicate_findings`（全局一致性检查 + evidence_strength + 统一四态报告状态）只有测试引用；web 的 `AdjudicationService` 只做了去重 + override。三套状态词表（FinalStatus / web ReportStatus / DB status）同名异物。
5. **CodeQL 多语言**：`scan_multi_language` 存在但 `scan()` 不消费 `multi_language`/`languages` 选项（落入 `**options` 丢弃）→ 多语言仓库只有主语言被 CodeQL 覆盖，日志却宣称 multi-language。
6. **`queries` 参数**：自定义查询列表损坏——.ql 路径被拼成非法 pack specifier，功能从未可用。
7. **`_prepare_source` 增量分支**：`if self.source_path is not None: return` 恒真（`__init__` 必赋值）→ DB 回读/zip 兜底/增量准备全部不可达死代码。

### 2.3 引擎逐个评估

#### AgentSession（最新，主力检测通道）
**优点**：read_file/list_dir 路径安全完备（resolve + relative_to 拦 symlink 逃逸）；工具输出源头限幅；历史压缩保留 tool 协议结构；预算阶梯（软提醒→3 轮宽限→硬停）+ stop_reason 分类干净。

**问题**：
- **P1 畸形 `submit_findings` 被静默当成"无漏洞"结论**：`_parse_args` 解析失败返回 `{}` 时仍 `submitted=True` 结束会话；引擎侧只在 step_cap/token_cap 零产出时降级——`stop_reason="submitted"` + 0 findings 被信任为"确认无漏洞"。**直接假阴性通道**（`agent_session.py:461-465, 541-547`）。
- **P1 工具全同步执行阻塞事件循环**：grep 每次调用全仓 `rglob` + 逐文件读；`get_call_chain` 对 5 种扩展名全仓扫描；`get_attack_paths` 无 file 参数时全仓重建 CPG。大仓上单次工具调用秒级到分钟级，期间并发会话/其他引擎/进度广播全部停摆，引擎超时的 `wait_for` 无法生效。
- **P1 grep 无 symlink 防护**：目录 symlink 环可近乎死循环；被 symlink 的**文件**不做 containment 校验（与 read_file 的严格校验不一致）→ 不可信仓库可把仓库外文件内容送进 LLM 上下文（`agent_session.py:292-314`）。
- P1 纯文本回复的"只提醒一次"未实现（每轮追加 nudge 烧预算）；P2 预算单位是字符非 token；P2 `get_call_chain` 每文件只取第一个调用者（`user_controlled` 证据系统性残缺）。

#### opencode_agent（引擎主体）
- **P1 suspicious_code 定位系统性错位**：所有 suspicious 条目 fallback 到 `task.files[0]`，转换函数完全忽略条目自带的 `file` 字段（`opencode_agent.py:826-829, 1417-1431`）。
- **P1 CPG 路径挂接死代码**（见十大发现 #9）：行号匹配恒失败，按 `confidence*5` 选路 → 给 finding 挂上与漏洞位置无关的"数据流路径"，污染下游多维评分。
- P1 follow_up_files 退役残留三处死代码 + 单文件 prompt 仍要求模型输出 `follow_up_files`（产出被解析后丢弃，纯 token 浪费）。
- P1 `_files_processed` 双重计数；P2 `_scan_iterative` 名为并发实为串行；P2 `_calibrate_severity`（有据置信度修正，难得的好设计）只挂在单轮降级路径，AgentSession 主路径不经过；P2 pydantic 校验失败整条 finding 静默丢弃（应 clamp 而非丢弃）。

#### Semgrep
- 优点：`_spawn_env` 修复只读 HOME 崩溃；P19 噪声规则双保险（CLI 排除 + 解析过滤）；gating/filtering/budget 决策全落 metadata 可审计。
- **P1 本地规则死资产 + rule_sets 安慰剂**（见 2.2）；P2 confidence 映射反向（缺省 0.8 > 显式 LOW 0.5）；P2 `--metrics=on` 默认外联；P2 首扫需联网拉 auto 规则、300s 超时覆盖下载阶段且无本地回退；P2 raw_output 全量 JSON 挂进 ScanResult（内存/报告膨胀）。

#### CodeQL
- 优点：纵深失败处理（build/db/analyze 独立超时 + 结构化错误 + 语言级状态聚合）；SARIF codeFlows → 真数据流证据（本轮最实质修复）；suite 级失败隔离。
- **P1 多语言死路径 + queries 损坏**（见 2.2）；**P1 confidence 全部硬编码 0.85**——无 codeFlows 的 note 级命中与有完整路径证明的 error 级注入同分，下游一切按 confidence 加权的评分失真；P2 `*-code-scanning` suite 名映射错误（每语言每次扫描一条必然失败的 suite warning，白耗时间）；P2 缓存校验弱（半成品库通过校验、哈希只采样前 1000 文件 → 陈旧库漏报、并发竞态）；P2 自定义 .ql 无增量价值（官方查询子集）。

#### AST 引擎
- 优点：语言范围诚实（不支持的语言明确计入 skipped 而非静默 0 findings）；常量字面量降置信是廉价有效的 FP 压制。
- **P1 检测面极窄且与 semgrep 高度重叠**（24 条规则、仅函数名匹配、零数据流、零净化器）——作为独立引擎边际价值接近零。
- **P1 不排 node_modules/vendor/dist**（只跳 test/tests 目录）且无 FindingBudget → JS 项目把压缩依赖里的 eval 全部报出，finding 洪水直通下游。
- **P1 每条规则重新 parse 整个文件且全同步**：24 规则 × N 文件 = 24N 次 parse，串行阻塞。
- **P1 framework 规则大面积模式过宽 + `_validate_framework_context` 是 no-op**：`render*` 任意调用即报 XSS（不查 autoescape=False）、任意 `.assign()` 报 critical 原型污染、`Class.forName` 报 critical（JDBC 样板每项目都有且 CWE 标错 502→应为 470）、任意 `redirect()` 报开放重定向、`context.Background()` 作为 finding 输出（这是代码风格不是漏洞）。**这批规则每条都在稳定产出 FP。**

#### logic_vuln_detector
- 优点：证据契约在解析层强制（missing_check/entry_point/attack_path 缺一丢弃）——全项目最实在的反幻觉机制；诚实自标注（SPECULATIVE + 封顶 0.6）。
- P1 绕过全局 LLM 并发管理器（50 区域顺序裸打 API，无限流退避）；P2 区域=整文件（大文件质量衰减）；P2 file/line 不回验存在性。

#### file_selector
- 优点：确定性零 LLM 成本；triviality 过滤按语言形态推敲过。
- P2 读取 OSError 的文件被永久排除出队列（权限毛刺 = 静默漏审）；`_read_head` 全树读 I/O 重。

### 2.4 裁决链路：「可利用性优先」的完成度评估

**结论：核心机制约 70-75%，工程收尾约 50%。"证据门在打分层是真的，在裁决和落库层靠约定而非代码保证。"**

**扎实的部分**（值得肯定）：
- confirming/supporting 证据分档全为确定性代码；**攻击面标签被显式封死不可单独确认**（`multi_dim_scorer.py:190`）；`HTTP_SAME_FILE`/`IMPORTED` 间接匹配降权。
- `dataflow_backed` 只能由 `confirming_evidence_count>=1` 结构化写入，LLM 无法伪造；门卫显式不信任散文里的 "poc" 字样。
- taint 0.00 已修（trace_from_sink 双路径接入，失败与判决区分，taint 证据注入 LLM prompt）。
- severity floor 防 critical/high 被薄证据打成 NOT_EXPLOITABLE（反方向漏报保护）。
- 对抗辩论的超时治理成熟（三轮超时语义、诚实 TIMEOUT 状态、429 自适应）。
- exploitability 在 final_score 占 40% 与 severity 持平——"可利用性优先"骨架正确。

**断裂的部分**（按危害排序）：
1. **P0 `exploitable` 状态落库丢失**（十大发现 #3）——默认配置（adversarial=False）下数据流背书的 EXPLOITABLE 在 DB 里就是 pending。
2. **P0 LLM 去重丢 finding**（十大发现 #4）——解析"成功"但分组未覆盖全部索引，绕过"解析失败保全"护栏。
3. **P1 LLM 兜底绕过证据门**（十大发现 #8）——multi-dim 判 NEEDS_REVIEW 后 LLM 单票可改 EXPLOITABLE，override 层不复查 `dataflow_backed`，对抗辩论默认关。
4. **P1 客观 taint 证据被捏造数据覆盖**：`_apply_verification_result` 用 `_build_taint_analysis_report` 产物整体覆盖真实 trace，而该 report 无 data_flow 时默认捏造 `HTTP_PARAM + FULL` source（`round_four.py:1939-1944`）——对抗辩论读到的是假证据。
5. **P1 启发式兜底用 LLM 自评确认漏洞**：arbiter 挂掉时 attacker 自评分高即 CONFIRMED（`arbiter.py:306-309`）——兜底应一律 NEEDS_REVIEW。
6. P1 完整裁决链是死代码（一致性检查/evidence_strength/统一四态均未上生产线）。
7. P2 置信度阈值碎片化：gatekeeper 0.9/0.85/0.5、arbiter 0.8、Trigger 0.6、multi-dim 0.2、evidence calc 0.5/0.8/0.9——散落 7 处无集中配置。
8. P2 CodeQL 证据索引 ±5 行模糊匹配可能张冠李戴；P2 辩论级去重键（type+目录）会误杀同目录第二个真漏洞；P2 `stop_on_critical` 是空操作。

### 2.5 置信度体系：全系统的地基问题

**四个引擎来源四种拍法**：CodeQL 恒 0.85、AST 恒 0.8、semgrep 规则作者定性标签（且缺省 0.8 高于显式 LOW 0.5，语义颠倒）、agent LLM 自报缺省 0.7。全系统只有两处置信度有真实依据：`_calibrate_severity` 的调用者字面量校准（还没挂到主路径）和 logic_vuln 的证据契约+封顶。

**下游后果**：多维评分、证据强度计算（`related_engines>=2 → STRONG`）、gatekeeper 自动确认（conf≥0.9）、报告排序——全部消费这些无信息量常数。"多引擎证据融合"的地基不牢。**这是继"最后一公里"之后第二个系统性问题**，建议建立统一的 confidence 赋值规范（证据分档 × 引擎先验 × 校准修正）。

### 2.6 提示词质量

单文件审计、logic_vuln、对抗辩论三条 prompt 链是资产（置信度锚定表、三要素证据契约、角色 CoT + 绕过技术库 + few-shot 均为上乘）。问题：
- **知识注入链断裂**（WooYun 死库 + patterns 只 7 类）；
- **报告倾向内部矛盾**：基础层"不确定不要跳过、报 suspicious_code"与增强层"宁漏勿误"方向相反地拼在同一个 system prompt 里；
- Agent 版系统提示与单文件版一致性维护得好，但单文件版仍要求输出已退役的 `follow_up_files`。

### 2.7 L1 情报层：检测上限的真正决定者

**L1 的探测召回率是 AI 层的硬上限，L1 的误报率是误压制的放大器，且错误传导几乎全部静默。** 四条传导链（均有代码证据）：
1. 入口可达性 → 严重度：不在入口文件集的 finding 被 round-4 降级 INFO（`round_four.py:158-162`）；
2. 攻击面 → 漏洞类存废：`has_http=False` + 报告存在 → 整类门控（十大发现 #5）；
3. 入口文件 → agent 注意力：entry_files 种子 FileSelector/TaskPlanner/logic_vuln；
4. `auth_required` 恒 False → 可利用性维度系统性偏向"未认证"。

具体缺陷：框架覆盖缺口（Django/Rails/Laravel/Koa/.NET/chi/fiber/beego 无 HTTP 探测器，而 TechStackDetector 明确认识这些框架）；AST 命中即短路跳过 MQ/RPC/Cron 探测；`@Service` 被当 Dubbo RPC 入口（Spring 项目攻击面膨胀）；Python 路由装饰器不校验 app_var（`@cache.get` 也是"HTTP 入口"）；CLI/WebSocket 枚举存在但零探测器来源。

**正面评价**：ApplicabilityGate 的 fail-open 哲学（无报告/低置信 → uncertain 放行）、压制可审计 + 逃生阀 + 前端透出三重兜底是教科书式的。问题只在"报告在但报告错了"这条路径上失效——修复方向是给报告加 `coverage`（框架支持矩阵），gate 只在框架受支持时才允许用 `has_http=False` 做负证据。

### 2.8 编排与流水线

**优点**：resume 语义完备（阶段/引擎/agent 任务三级粒度，`completed & restored` 交叉校验防漂移，legacy phase 名映射免迁移）；引擎超时优雅停止保留部分结果；`_serialize_resume_data` 单一构造点（注释记录了教训）。

**问题**：
- **P1 引擎全灭 → 假成功**：每个引擎异常被吞（continue），全失败时 `scan_results` 为空仍走完 pipeline 返回 `success: True, findings_count: 0`。
- **P1 大仓任务化静默失效**：8 任务 × 25 文件 = 200 文件上限，`coverage_floor=0.3` → **>666 文件的仓库永远触发低覆盖兜底 → 空 plan → flat 扫描按 size 扫 50 个文件（<1% 覆盖），无任何 surfaced 告警**。任务化是 Phase 20 的核心交付，在真实大仓上 100% 不生效。
- P1 exploitability 阶段（最长 LLM 阶段）无 per-finding checkpoint 也无 gatekeeper 预过滤（adversarial 阶段反而有，不一致）。
- P2 `ScanContext` 类型化载体名存实亡（实际通道是闭包 + self 属性）；嵌套产物无 schema 版本（升级后旧 checkpoint 恢复静默降级为 flat 重扫）；token 统计阶段在落库后（该阶段失败 → finding 已可见但扫描状态 failed）。

### 2.9 大仓（10K+ 文件）真实场景推演

按发生顺序（均有代码依据）：
1. **最先卡死**：L1 静态探测同步阻塞事件循环（TechStackDetector 全仓 rglob 逐文件读 + Tree-sitter 解析无文件数上限）——期间进度推送、其他协程全部冻结数分钟；
2. **最先质量崩（静默）**：任务化退化（2.8）→ 扫 0.5% 文件；
3. **最先类误杀**：gate 探针只看字典序前 500 文件的前 64KB → 大仓负证据基于截断样本，0.72-0.75 置信度刚好过 0.7 阈值 → 整类压制；
4. **最先硬失败**：semgrep 300s 硬超时对 10K 文件偏紧（超时整引擎作废，无宽限窗）；
5. **最先成本爆炸**：exploitability 全量 finding 逐个 LLM 验证无预过滤、无中间 checkpoint。

**一句话：大仓上流水线不会报错——它只是安静地变成一个扫 50 个文件、压制若干漏洞类的低配扫描器。**

---

## 3. 平台自身安全（处理不可信代码的 SaaS）

### 攻击者视角：恶意租户最有把握的 3 条路径

1. **"构建即 RCE"**：上传含恶意 `mvnw`（或 `requirements.txt`/`package.json scripts`）的 zip → CodeQL 建库阶段在 worker 内执行 `./mvnw compile`（`builders/java.py:306`；`executor.py` 对复合命令还有 shell 回退——但 exec 路径同样是执行恶意命令，shell 回退只是雪上加霜）。得手后：读共享卷其他租户源码 → 直连 postgres（compose 弱口令且端口映射宿主）拿 users/llm_configs（API key 明文列）→ 连无密码 redis 操纵队列/伪造广播。
2. **zip 旁路扫平台自身**（十大发现 #2）：`{"source_type":"zip","source_path":"/app"}` 合法通过 schema（validator 明言 "git/zip source types are untouched"）→ orchestrator else 分支照单全收 → agent 的 `read_file(".env")` 通过仓库 containment 校验（source_path 就是 /app）→ JWT secret 与 API key 作为 finding 证据写库 → `GET /scans/{id}/report` 取回。**零 RCE、纯 API 合法调用拿到平台最高密钥。**
3. **抢占 admin / 滥用全局配置面**：新部署自动种子 `admin/deepvuln`（`auth_service.py:110`）+ 登录限流默认关闭（`rate_limit_enabled=False`，slowapi 装饰器静默失效）+ `/auth/seed` 无鉴权暴露 + 无角色模型（任何登录用户等价 admin）→ GET `/system-settings` 明文拿 GitHub/NVD token；或建 `provider=custom, base_url=http://169.254.169.254/...` 的 LLM config 调 `/validate`——**web-api 替攻击者打内网且错误分支回显响应体**（带读原语的 SSRF）。

### 其他已确认问题

- **P1 git 参数注入**：`base_ref` 无校验直接拼 `git diff {base}...{head}` / `git checkout --force {ref}`（`incremental_scan.py:165-174, 264-266`），`--output=/home/...` 类 ref 可实现半受控任意文件覆盖；`branch`（orchestrator 读取 `config.get("branch")`）同样无校验。
- **P1 zip symlink 缺口**：tar 分支校验 linkname 但 zip 分支不校验 symlink 成员目标 + 无解压总量上限（zip bomb）。
- **P1 local 路径校验不充分**：denylist 不含 `/opt` `/app` `/home` `/srv`，`local_scan_roots` 默认空（默认放行而非默认拒绝）。
- **P1 .env 入镜像**（十大发现 #10）。
- P2 CSV 导出无公式注入防护；P2 cancel 的 revoke+acks_late 组合可致任务重入队（费用放大）；P2 无每用户并发/队列深度上限；P2 token 预算列纯展示从不截停；P3 WS token 走 query 参数、无登出黑名单。

### 做得对的部分

上传端点（UUID 文件名、扩展名白名单、流式限长）；JWT 算法白名单显式传入 + 启动拒绝默认 secret；Celery JSON 序列化锁定；SQLAlchemy 全程参数化（无 SQL 注入）；tar 分支的 linkname/设备文件校验；agent_session read_file 的 containment 实现；报告 HTML 全量转义。

**修复优先级**：worker 沙箱化 + 网络隔离（根本）→ zip/local 路径校验按"最终使用的路径"收紧（一行类型判断）→ .env 出镜像 + compose 收敛端口口令 → SSRF 校验器（私网/环回/元数据段 + DNS 重绑定防护）→ 默认开限流 + 登录锁定 + 随机化种子密码。

---

## 4. 基准评测可信度

**判定：作为回归冒烟指标诚实可用；作为对外质量宣称不可信。**

F1 0.750 度量的是：9 个**自建**的、每例 2-3 文件的教科书式成对靶场（truth.json 自标"同型仿写"），**单次**运行，修复后匹配器，case 级召回 9/9 + 6 条 finding 级误报的 micro-F1。

**它不度量**：泛化性（owasp-subset 150 例零运行，DB 实证 54 条 benchmark scan 全是 mini）；统计稳定性（同配置 FP 波动带 4-5 条，±1 条 FP = ±3 个 F1 点，"任务化提升"完全在带内）；真实仓库能力（FileSelector/任务池/gate 在 mini 上"结构性无法体现"——change-log 自认）；per-CWE 召回（每类 1 例）；FP 密度与成本效率。

**可信度问题**：
- **README 进度表三种口径混排 + 编号错位**：前两行是旧匹配器废数字、第三行是新口径重评，0.462→0.643→0.750 的进步叙事不同口径不同衡；"run2"标签全仓库只存在于 README（实为 change-log 的 run3）；失败的 run1 被静默丢弃。
- **TP 封顶 1/case + 引擎间相互印证被记 FP**：盘上 6 份报告每份都把 py-cmdi 文件上 ast_engine 的真实命令注入检测记为 FP——precision 被结构性低估，度量的是"多余告警数"而非"错误告警率"。
- **"safe 零 FP"曾是匹配器 bug 构造的假象**：修正后真实 safe FP=4；重评本身正当（有 commit + 7 单测），但 run3/run4 数字未重评继续展示、对标文档"safe-FP 26→0"回执未勘误、重评脚本未入库、run5 原始 report 不在盘上（0.750 无法独立复核）。
- README 主打 0.750 甚至不是当前系统的最新测量（09-08 run_agent_native 实测 0.720）。

**值得肯定**：truth 机器可读 + selfcheck、匹配器 bug 被自审发现并修复、逐轮量化记录的工程纪律在同规模项目里属上乘。

**改进优先级**：跑通 owasp-subset 150 例（先修 pom.xml 包装 + helpers 依赖 + 类型匹配口径）> 统一口径重评全部历史 run（脚本入库 + report 附 matcher 版本）> 每配置 N≥5 次重复报均值±区间 + P/R-F1@conf 曲线 > 匹配器类型学修复（rule_id→漏洞家族显式映射 + 异引擎同类 finding 记 corroboration 不记 FP）> report 环境指纹（engines/config/model/commit）。

---

## 5. 工程质量

**正面**：测试 3220 通过（新增引擎均有测试覆盖）；错误处理普遍有结构化失败类型；日志普遍带因果注释（P19/P2/A4 等修复注释是资产）；ruff 有缓存在用。

**问题**：
- 死代码规模可观：`scan_multi_language`、`queries` 参数、`_prepare_source` 增量分支、GitOperations/WorkspaceManager 加固栈、`get_enabled_pack_configs`、`NO_HTTP_DISABLED_RULES`、follow_up 三处、`stop_on_critical` 空操作、rounds 1-3（默认只走 Round4）——**大量"看起来是能力"的代码实际不可达**，误导维护者与用户。
- `docs/ai/current-goal.md` 记录"2467 passed"已过时（现在 3220）；1 个失败测试是默认值漂移（并发 5→10）。
- import 即副作用（引擎注册在模块导入时）；`ScanContext` 装饰品；`max_memory_mb` 纯装饰参数。
- 前端 71 个 TS/TSX 文件未深入审查（本次以检测链路为主）。

---

## 6. 改进路线图

### P0 —— 立即修（安全 + 正确性，多数是小时级修复）

| # | 修复 | 工作量 | 备注 |
|---|------|--------|------|
| 1 | zip/local 路径校验按"最终使用的路径"收紧：zip 类型非 .zip 后缀一律拒绝；local_scan_roots 默认拒绝而非放行 | ~小时 | 关闭最高危外泄原语 |
| 2 | `_derive_finding_status` 补 `"exploitable"` 映射（建议 → confirmed 或独立状态） | 分钟 | 一行映射 |
| 3 | LLM 去重解析后校验分组覆盖，未覆盖 finding 一律保留 + 告警 | 小时 | 关闭真阳性蒸发通道 |
| 4 | Round4 LLM 兜底产出 EXPLOITABLE 时强制降 CONDITIONAL 或强制走对抗辩论；`apply_exploitability_override` Rule 3 复查 `dataflow_backed` | 小时 | 证据门闭环 |
| 5 | 攻击面报告加 coverage/框架支持矩阵；gate 只在框架受支持时允许 `has_http=False` 做负证据 | 1-2 天 | 关闭整类误杀 |
| 6 | `.dockerignore` 加 `.env*`；compose 移除 postgres/redis 宿主端口映射 + 强口令；随机化种子密码 + 默认开限流 | 小时 | 部署面收敛 |
| 7 | worker 沙箱化（gVisor/seccomp/Firecracker、egress 白名单、与 DB/Redis 网络隔离、资源限额） | 1-2 周 | 架构性，唯一治本项 |
| 8 | agent `submit_findings` 解析失败不置 submitted（回喂错误要求重发或标记可降级） | 小时 | 关闭假阴性通道 |

### P1 —— 近期（检测有效性 + 大仓可用性）

1. **接线死资产**（2.2 全清单）：SCA 入流水线、WooYun 注入提示词、本地 semgrep 规则入主路径、CodeQL 多语言/queries 修复、完整裁决链上生产线。
2. **统一置信度体系**：CodeQL 按 security-severity+codeFlows 分档、semgrep 缺省降 0.5-0.6、`_calibrate_severity` 挂到 AgentSession 主路径、阈值集中到 thresholds 配置。
3. **修证据挂接 bug**：CPG 路径 parts[3]、suspicious_code 尊重自带 file 字段、taint_report 不覆盖真实 trace（删捏造分支）。
4. **大仓可用性**：L1 探测/agent 工具全部 `asyncio.to_thread` 化；TaskPlanner 覆盖率改按入口覆盖计算 + 大仓按比例放大；gate 探针区分"没探完"与"探了没有"；AST 引擎复用 `_SKIP_DIRECTORIES` + FindingBudget + 一次 parse 多规则。
5. **修 ast framework 规则 7 个 P0 模式缺陷**（render/assign/forName/redirect/extra/CORS/context-deadline——最后一条建议直接删除）。
6. **裁决收尾**：adjudication 状态词表三套合一；门卫 FP 正则收紧 + 决策落盘；启发式兜底移除 CONFIRMED 分支。
7. **提示词统一**：报告倾向指令对齐（suspicious_code 是唯一出口）；patterns 补 8 类缺失条目；删 follow_up_files 契约。
8. **平台安全**：git ref 白名单校验；zip symlink/总量上限；LLM base_url SSRF 校验器（私网/环回/元数据段+锁 IP）；CSV 公式注入防护；每用户并发与队列上限；token 预算真实截停。

### P2 —— 规划

- 引擎全灭时显式失败而非假成功；exploitability 分批 checkpoint + gatekeeper 预过滤；嵌套产物 schema 版本化；grep 用 ripgrep 子进程 + 目录清单缓存；rounds 1-3 接入默认路径或明确删除；benchmark 环境指纹与重复实验；php 规则激活 / rust 明确声明不支持；角色模型（admin/普通用户）+ 多租户归属列。

### 高 ROI 行动清单（如果只做 5 件事）

1. 修 zip 旁路 + `.env` 出镜像（小时，关闭最容易被利用的外泄路径）
2. 修 `exploitable` 映射 + 去重丢 finding + LLM 兜底绕证据门（合计 ~1 天，让核心卖点的最后一公里真正闭环）
3. WooYun 注入提示词 + SCA 接线（~2-3 天，把最大的两块死资产变成检测能力）
4. 攻击面 coverage 矩阵 + gate 负证据条件化（1-2 天，关闭整类误杀）
5. ast framework 规则修复 + CodeQL confidence 分档（~1 天，直接压 FP）

---

## 7. 结论

**架构方向是对的**：把「情报 → 多引擎 → 证据验证 → 裁决排序」串成链路、用确定性代码做证据门、用 LLM 做它擅长的语义判断——这个设计比"跑完工具堆告警"的扫描器高一个层次，裁决层和提示词工程是真实资产。

**但当前状态是"设计完成度 ≫ 生效完成度"**：核心卖点状态在落库时丢失、证据门可被 LLM 兜底绕过、最大的一块检测知识库（WooYun）和一整个子系统（SCA）是死代码、自建规则一半在稳定产 FP、大仓上任务化静默失效。检测的有效性上限实际由「semgrep auto + CodeQL 官方套件 + 提示词」决定，而项目的差异化层（裁决、证据、情报）要么有最后一公里断裂，要么没接线。

**平台自身的安全性低于其作为安全工具应有的标准**：处理不可信代码的系统，worker 无沙箱、路径校验有旁路、默认凭据 + 无限流。在对外提供服务前，第 6 节 P0 清单必须清零。

建议下一步把「P0 正确性四连」（zip 旁路/exploitable 映射/去重丢弃/证据门绕过）作为单个修复批执行——它们都是小改动，但每一处都在直接背叛系统自己声明的原则。
