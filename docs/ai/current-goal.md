# Current Goal

> **状态**: ✅ 已立项（2026-08-26）— Phase 19 完成 + **Phase 20 完成（2026-08-28）：P-A1 攻击面任务化 + P-A2 Gate 适用性门控 + 任务级 checkpoint 续扫端到端验证通过；P-A3/P-A4 决议不做**
>
> **Goal ID**: phase19-benchmark-eval（Phase 20 作为同 goal 延伸执行）
> **创建日期**: 2026-08-26
> **上一 goal**: Phase 18 — 精度链路接通与多语言可达性补齐（✅ 2026-08-25 关闭）
> **当前执行**: Phase 19（run4 基线 FP 21→10 / F1 0.643 / R 1.0）✅ + Phase 20（P-A1/P-A2 落地 + 续扫链路修复）✅ → **下一步：N2 扩 owasp-subset 150 例验证泛化 + run5 mini 基准回归（进行中）**

---

## 🆕 2026-09-08 会话产出（二）— 全项目深度审查 + 审计修复第一批（P0/P1 八项）✅ 3254 passed

- **审查报告**: `docs/ai/audit-2026-09-08-full-project-review.md`（6 通道并行深查：引擎/裁决链路/L1+编排/Web 平台安全/规则与提示词/基准方法论；关键 P0/P1 全部人工复核属实；总判断——裁决层设计出色、检测地基偏薄、工程收尾留有大量断点）
- **本批修复 8 项**（详见 change-log 2026-09-08 第二条）: ① exploitable 状态映射缺失（落库 pending）② zip source_type 路径旁路（任意目录扫描+外泄）③ LLM 去重未覆盖 finding 静默丢失 ④ submit_findings 畸形参数被当"无漏洞"结论 ⑤ CPG 证据挂接行号解析恒失败 ⑥ suspicious_code 定位错位 ⑦ 裁决 Rule 3 证据门（EXPLOITABLE 需 dataflow_backed）⑧ .env 入 Docker 镜像
- **测试**: 新增 33 个回归测试；全量 **3254 passed / 0 failed / 6 skipped**（修复前 3220/1 failed）
- **审查确认但未在本批修复的架构性大项**（按优先级）:
  1. **worker 沙箱化**（恶意仓库构建 = worker RCE：mvnw/gradlew/pip install；executor 对复合命令还有 shell 回退）——根本项
  2. **死资产接线**: WooYun 1.2 万行知识库零引用 / SCA+CVE 子系统未接流水线 / 本地 semgrep 规则死资产 / CodeQL 多语言+queries 参数损坏
  3. **攻击面 coverage 矩阵 + gate 负证据条件化**（Django 等框架探测缺口 → 整类漏洞被门控清除）
  4. **大仓可用性**: L1/agent 工具同步阻塞事件循环、TaskPlanner >666 文件静默退化、AST 引擎不排 node_modules
  5. 置信度体系统一（CodeQL 恒 0.85 / AST 恒 0.8 / semgrep 缺省 0.8>LOW 0.5）
  6. 平台安全次级项: git ref 注入、zip symlink/炸弹、LLM base_url SSRF、默认 admin/deepvuln+限流关闭、CSV 公式注入
  7. 基准可信度: README 口径混排、9 例噪声带、TP 封顶把引擎相互印证记 FP、owasp-subset 从未运行

---

## 🆕 2026-09-08 会话产出 — Agent 引擎真 Agent 化（原生 function calling）✅ mini 验证 F1 0.562→0.720

- **交付**（详见 change-log 2026-09-08）: LLM 客户端原生 tool calling（tools/tool_calls + 网关新要求 x-opencode-session 头）；`AgentSession` 六工具多轮审计会话（read_file/grep/list_dir/get_call_chain/get_attack_paths/submit_findings，路径安全+双预算保险丝+历史压缩）；任务池与迭代路径全部切换为会话执行，单轮降级保底；配置 agent_max_steps/agent_token_budget/agent_sweep_chunk
- **mini 基准（run_agent_native）**: **TP9 / FP7(safe:4) / P 0.562 / R 1.0 / F1 0.720**（vs 单轮基线 FP 14→7、P +44%、F1 +28%、token 229.5K +39%）；零降级、每任务 3-5 轮正常交卷；agent 侧 FP 从 4-5 个压到 2 个，残余主源全在 semgrep/codeql 通用规则
- **测试**: 新增 23 个（会话/工具安全/降级）；全量 **2467 passed / 0 failed**
- **下一步优先级**:
  1. 真实大仓验证（1388 文件仓跑一轮，看预算硬闸与 token 曲线）
  2. **N3** 残余 FP 校准——焦点已明确转移到 semgrep/codeql 通用污点规则（agent 侧已不是主源）
  3. N2 owasp-subset 150 例泛化（pom.xml 包装让 Java 吃 CodeQL）
  4. 观察项维持：Finding.status pending vs conditional；omen 大仓上 max_steps/token_budget 调参

---

## 🆕 2026-09-06 会话产出 — Agent 迭代审计循环（FileSelector + follow_up_files）✅ 已验证

- **交付**（`1f177bc`）: agent 引擎文件选择重做——`FileSelector` 琐碎过滤 + 确定性风险排序（入口点/PageRank/风险信号）替代"体积升序截断 max_files"；迭代循环支持 LLM `follow_up_files` 追看（路径校验 + 衰减优先级回队）+ 连续无发现早停（`agent_early_stop_patience`，默认 30）；orchestrator 把 L1 攻击面入口点喂给 agent
  - ✅ **下述"任务池集成缺口"已于 2026-09-08 真 Agent 化时解决**（任务池与迭代路径统一为 AgentSession 会话执行，follow_up_files 机制被原生探索取代退役）
- **测试**: test_file_selector 21 个 + test_opencode_agent 迭代循环 9 个；test_l3+test_web 全量 **2444 passed / 0 failed**
- **mini 验证（双轮，详见 change-log 2026-09-06）**: 任务池路径回归轮 TP9/FP14/F1 0.562/164.7K；迭代循环轮（task_split=false）TP9/FP13/F1 0.581/193.5K——召回四连稳 9/9，FP 在 agent 波动带内，循环端到端无回归。mini 太小（每例 2-3 文件），循环收益要在真实仓库体现（手工实测 1388 候选/过滤 113 琐碎/49 入口点）
- **⚠️ 下一步优先级更新**:
  1. **任务池集成缺口**：默认 task_split=True 的 `_scan_with_tasks` 不经过 FileSelector/迭代循环（逐任务文件清单来自 plan + sweep 按 plan 顺序截断）——真实仓库默认配置下新循环不生效。方案：sweep 接 FileSelector + 逐任务 follow-up
  2. **N3** agent 低价值 FP 校准（最大 FP 源，报告口径可默认 conf≥0.8/0.9）
  3. **N2** owasp-subset 150 例（先给 make_owasp_subset.py 加 pom.xml 包装让 Java 吃到 CodeQL）
  4. N6/N7 维持；观察项：Finding.status pending vs conditional 语义

---

- **本机（WSL2）裸机评测栈已常驻**: sqlite（data/deepvuln.db）+ Redis + celery（--pool=solo）+ uvicorn :8000；`.venv` Python 3.14 全依赖装好。重启命令: `redis-server --daemonize yes` + `.venv/bin/python -m celery -A src.web.tasks.scan_tasks worker -l info -Q scan --pool=solo`（需 `set -a; . ./.env; set +a`）+ `.venv/bin/python -m uvicorn src.web.main:app --port 8000`。admin 密码见 .env 注释
- **LLM = opencode-go / omen-alpha**（seed_llm_config.py 已切；key 在 DB llm_configs）。omen 是 reasoning 模型：max_tokens 必须给足；网关 CF 1010 封 Python-urllib 默认 UA（httpx 默认 UA 放行）；84 请求压测 100% 成功
- **CodeQL 2.25.1 本机可用**（/opt/codeql）：Python/Go 端到端出 findings；查询包必须 pin 旧版（registry manifest 格式升级，新包要 CLI≥2.26.4），且安装失败会留空壳版本目录需手清；Java 需可构建项目（mini/owasp 靶场无 pom → 软失败，预期）
- **本机 mini 双轮基线**: 无 CodeQL F1=0.643（FP 10）→ 有 CodeQL conf≥0 F1=0.562（FP 14，其中 CodeQL 仅 1 条，余为 agent 波动）；**conf≥0.9 高置信带 F1=0.857 / P=0.750**；召回三连稳（9/9，R=1.0）。**CodeQL confirming 实证**: go-cmdi rating likely→exploitable
- **下一步（更新优先级）**: ① N3 agent 低价值 FP 校准（当前最大 FP 源，报告口径可先默认 conf≥0.8/0.9）；② N2 owasp-subset（建议先给 make_owasp_subset.py 加 pom.xml 包装让 Java 吃到 CodeQL）；③ N6/N7 维持；④ 观察: 有 CodeQL 时真漏洞 web Finding.status=pending vs 无 CodeQL 为 conditional，status 列语义待核

---

## 🆕 Phase 20 — P-A1/P-A2（2026-08-28 完成）

**背景**: Codebuddy Security 对比文档（`benchmark-vs-codebuddy.md`）产出 4 个借鉴项；用户决议只做 P-A1（攻击面任务化）/ P-A2（适用性门控），P-A3（进程隔离复核）由现有 attacker/defender/arbiter + VerificationGatekeeper 覆盖不做，P-A4（自动补丁）不排期。

**交付**:
1. `ApplicabilityGate`（`src/core/applicability_gate.py`）——攻击面/技术栈/轻量探针三类确定性信号，12 个漏洞类逐一判定；fail-open（数据缺失→不确定→放行）；与 semgrep RuleGating 在 `extra_disabled_rule_ids` 汇合；gate 压制 finding 进 P3 式审查队列（`include_gated_findings` 逃生阀）
2. `TaskPlanner`（`task_planner.py`）——入口点按模块聚成 ≤8 个风险语义任务（`<模块>-<风险动词>`），gate 裁剪 focus；零入口点/覆盖率<30% 兜底回扁平路径（mini 行为不变）
3. Agent 任务池——per-task `vulnerability_focus` 聚焦、单任务失败隔离、`metadata["task_id"]` 打标、`on_task_complete` 回调、任务级 checkpoint 续扫（跳过已完成任务 + 并入部分结果）
4. 顺带修复 2 个**既有** resume bug（engines 空跑 / source_path str 崩溃）+ 1 个漏传（semgrep 分支 attack_surface）

**验证**:
- 多模块合成靶场（3×Flask 模块）live 扫描：3 任务 → 恰好 3 个正确类型/位置/severity 的 findings，零跨类型 FP；gate 正确裁剪 crypto_misuse/deserialization
- **任务级续扫端到端**：中途 SIGKILL → resume → 计划确定性重建 → 已完成任务跳过（16s/4.4K tokens vs 全跑 ~50s/12K）→ 3 findings 无重复
- 单测 +82 全绿（gate/planner/任务池/checkpoint）；`tests/unit` 全量对比干净基线无回归
- **run5 mini 基准**：TP=9 FP=11(safe:0) FN=0 → P=0.45 R=1.0 F1=0.621；token 105,960（-2.9%）；vs run4（FP=10）新增 1 条 java-sqli 上 agent xss FP —— 根因=HTTP 面默认全动词展开进 focus，servlet 场景诱导；**列为 N7（focus 证据门槛），暂不实施**

**下一步（优先级序）**:
1. **N7** focus 证据门槛——xss 等展示类动词仅在直接信号命中时进入任务 focus（注意勿误伤真实检出）
2. **N2** 扩 owasp-subset 150 例（75/75，11 类）验证 P-A1/P-A2 泛化性
3. **N6** CPG get_attack_paths ↔ taint 维度打通（sink 层仍 0.00）

---

## 📊 当前状态快照（新会话先看这个）

### 已完成（截至 2026-08-28，全部已 commit）

**提交主线**（本会话 8/26–8/28，9 个 commit）:
- `af95bb6` 基建 + Phase 19 立项（benchmarks/ 全套、AST 规则 7 条修复、LLM trace、deepseek-v4-flash 接入）
- `695707c` **P1**：semgrep 零 findings（HOME 不可写 → SEMGREP_LOG_FILE 注入 + 相对路径 resolve）
- `cfa807b` **P3**：agent is_suspicious 条目抽离审查队列（include_suspicious_findings 逃生阀）
- `d6fe649` **P4**：java-cmdi 根因（provider 503 + 模型下线）→ deepseek-v4-flash 迁移
- `d0df699` 第二轮 mini 基线落档
- `d987d4e` **P19**：semgrep 噪声规则剔除（use-tls / no-direct-write）
- `9237732` **P2 入口层**：tree-sitter 字节/字符错位（4 处）+ Java Servlet 识别
- `c8f72ee` **P2 收尾**：sink 白名单补 Java 调用类型 + 语言专属 sink pattern

**要点**:

1. **基准基础设施** `benchmarks/`: fetch.sh 五大第三方源 / mini 9 case（vuln-safe 成对）/ OWASP 子集 150 例（seed=42）/ run_benchmark.py（selfcheck + api）
2. **AST 规则**: 7 条编译失败清零（6 条 S-expression + TS 语言加载回退），27/27 编译通过
3. **LLM trace**: `DEEPVULN_LLM_TRACE` JSONL 落盘（不落 api_key）
4. **LLM 模型**: opencode-go / **deepseek-v4-flash**（2026-08-27 从 ox-alpha-free 迁移——该名已下线 401）
5. **第二轮 mini 基线**（9 case 全跑完，P1+P3+P4 后 + deepseek-v4-flash）:
   | conf>= | TP | FP | FN | P | R | F1 |
   |---|---|---|---|---|---|---|
   | 0.0 | 9 | 21 | 0 | 0.300 | **1.000** | 0.462 |
   | 0.7 | 9 | 15 | 0 | 0.375 | **1.000** | 0.545 |
   | 0.8 | 9 | 8 | 0 | 0.529 | **1.000** | 0.692 |

   总 token: **135,273**（27 次 LLM 调用，0 失败）；对比首轮（conf>=0）：TP 8→9（FN 清零）、safe-FP 26→0（P3）、R 0.889→1.0、P 0.235→0.300、F1 0.372→0.462。残余 FP 21 全为 vuln 文件上其他类型（agent 跨类型 + semgrep 通用规则——后者已被 P19 剔除）。
6. **P19 噪声裁剪**: semgrep `use-tls`/`no-direct-write-to-responsewriter` 默认剔除（run3 的 10/21 FP、零 TP）；引擎级验证 go-ssrf 8→2、go-sqli 7→2、go-cmdi 4→1。预期第三轮 FP 21→11、F1 0.46→~0.62。
7. **P2 全链路（入口 + sink 两层）**: 三语言攻击路径全通——java `doGet→exec`、py `ping_host→system`、go `cmdiVulnHandler/ssrfVulnHandler/sqliVulnHandler→sink`（此前全 0，exploitability 全 not_exploitable）。
8. **第三轮 mini 基线**（run4，9 case 全跑完，重启加载全部新代码 P1/P2/P3/P4/P19 + deepseek-v4-flash）:
   | conf>= | TP | FP | FN | P | R | F1 |
   |---|---|---|---|---|---|---|
   | 0.0 | 9 | 10 | 0 | 0.474 | **1.000** | **0.643** |

   对比第二轮（run3，同 conf>=0 口径）：FP 21→**10**（超出预期 11）、P 0.300→0.474（+58%）、F1 0.462→0.643（超出预期 ~0.62）；R 恒 1.0、safe 零 FP 保持。**P19 量化生效**（semgrep FP 15→5，use-tls/no-direct-write 10 条全灭）；**P2 入口层量化生效**（semgrep finding 出现 `is_entry_point=true/HTTP_SAME_FILE`、reachability 维度 1.00，此前 0.10/无）；**P2 sink 层未达预期** → exploitability 仍全 not_exploitable（taint 维度 0.00，trace_from_sink 未连通三语言攻击路径）→ 新增 N6。Token：9 例主线 ≈109.2K（30 次 LLM 调用，0 错误；另 2 例重复扫描 ~28K 已取消）。残余 10 FP：agent 4（跨类型 sql_injection×2/command_injection×2）+ semgrep 5（tainted-url-host×2/tainted-sql-string×2/dangerous-exec×1）+ ast 1 —— 全为 vuln 文件其他类型误报（N3 方向）。
9. **N5 checkpoint 修复**: worker 进程从未 `init_db()` → `checkpoint_service.get_session_local()` 抛 "Database not initialized"。修复 `src/web/tasks/scan_tasks.py`：`_execute_scan_async` 内 try `get_session_local()` except RuntimeError → `await init_db(db_settings.url)`（幂等）。验证：冒烟扫描（scan 42）全程 0 checkpoint 报错，日志出现 "Cleaned checkpoint for scan 42"。

### 开放问题状态（P1–P4 全部关闭）

| # | 问题 | 影响 | 建议 |
|---|---|---|---|
| ~~P1~~ | ~~Semgrep --config auto 产 0 findings~~ | ~~引擎级检出为空~~ | ✅ **已修复 2026-08-26**：HOME 不可写致 semgrep 启动崩溃（引擎注入 SEMGREP_LOG_FILE）+ 相对路径双解析（resolve）；`HOME=/root` 下 python/go/java mini 均检出，4 项新测试 |
| ~~P2~~ | ~~CPG 可达性全标 not_exploitable~~ | ~~exploitability 判定质量低~~ | ✅ **已修复 2026-08-28**：①入口层（UTF-8 字节错位 + Servlet 识别）；②sink 层（finder 白名单补 Java method_invocation）+ 语言专属 sink pattern（go 补 SSRF/SQL）；三语言攻击路径全通；剩余扩展项：更多 sink 词表可随基准扩 |
| ~~P3~~ | ~~safe 文件 FP 多（agent 产低置信度 suspicious 条目）~~ | ~~Precision 低~~ | ✅ **已修复 2026-08-26**：suspicious 条目抽离为审查队列（默认不进报告，`include_suspicious_findings` 逃生阀可恢复）；DB 模拟 Precision 0.160→0.333、F1 0.271→0.485，零 TP 损失 |
| ~~P4~~ | ~~java-cmdi 漏报（agent 未识别 Runtime.exec 为 cmd_injection）~~ | ~~Recall 缺口~~ | ✅ **已修复 2026-08-27**：根因①run1 时该文件 agent 调用遇 provider 503 → FN；②`ox-alpha-free` 模型名已下线（401）→ 改用 deepseek-v4-flash 后 agent 检出 command_injection conf=1.0；semgrep（P1 后）另检出 tainted-cmd-from-http-request，双引擎覆盖 |

### 后续工作（按优先级）

| # | 项 | 说明 |
|---|---|---|
| ~~N1~~ | ~~第三轮 mini 基线~~ | ✅ **已跑（run4）2026-08-28**：FP 21→10（超预期 11）、F1 0.462→0.643（超预期 ~0.62）、R 恒 1.0、safe 零 FP。P19 生效（semgrep FP 15→5）；P2 入口层生效（reachability 1.00/HTTP_SAME_FILE）；**P2 sink 层未达预期**（taint 0.00，exploitability 仍全 not_exploitable）→ 转 N6 |
| N2 | **扩样本 owasp-subset** | 150 例（75正/75负、11 类）跑通后验证泛化；token 预估 1.5M–2M |
| N3 | **残余 FP 类型校准** | run4 的 10 FP 中 agent 跨类型占 4（ssrf 文件报 cmdi 等）；semgrep 残留 5 条通用规则（tainted-url-host 等）；可做 finding 与调用点/入口类型的绑定过滤 |
| N4 | **sink 词表扩展** | CPG 语言专属 pattern 当前覆盖 exec/http/sql/template；随 owasp 11 类（crypto/deserialization 等）扩词表 |
| ~~N5~~ | ~~worker checkpoint 修复~~ | ✅ **已修复 2026-08-28**：worker 缺 init_db() → `_execute_scan_async` 内幂等初始化共享 session 工厂；冒烟扫描 0 报错 |
| N6 | **CPG 攻击路径接入 exploitability taint 维度** | 新增（run4 暴露）：P2 的 CPG `get_attack_paths`（三语言攻击路径全通）与评分 taint 维度（`_taint_tracker.trace_from_sink`，call_graph 数据流）未打通——入口层量化生效（reachability 1.00）但 taint 0.00 → rating 仍 not_exploitable。目标：把 CPG 路径/taint 证据接到 `TaintTrackingScorer` 或让 trace_from_sink 复用语言专属 sink pattern |

### 环境备忘

```bash
# 本机开发栈（无 docker；sqlite + redis + celery solo）
redis-server --daemonize yes
export DEEPVULN_DB_URL="sqlite+aiosqlite:////opt/pro/DeepVuln/data/deepvuln.db"
export CELERY_BROKER_URL="redis://localhost:6379/0" CELERY_RESULT_BACKEND="redis://localhost:6379/0"
export DEEPVULN_LLM_TRACE="/opt/pro/DeepVuln/data/llm_trace"
export DEEPVULN_SECURITY_JWT_SECRET="<openssl rand hex 32>"  # 或读 /tmp/dv_jwt_secret

# web (uvicorn)
.venv/bin/python -m uvicorn src.web.main:app --host 127.0.0.1 --port 8000

# celery worker（--pool=solo 绕沙箱禁 /dev/shm；必须 -u ALL_PROXY 因 httpx 缺 socksio）
.venv/bin/python -m celery -A src.web.tasks.scan_tasks worker -l info -Q scan --pool=solo
# ↑ 启动前: unset ALL_PROXY all_proxy

# benchmark
DEEPVULN_URL=http://127.0.0.1:8000 DEEPVULN_USER=admin DEEPVULN_PASS='DvBench#2026' \
    .venv/bin/python benchmarks/eval/run_benchmark.py --target mini
```

⚠️ admin 密码为 `DvBench#2026`（2026-09-05 重置；旧记录 dvbench2026 已失效）。DB 在 `data/deepvuln.db`。

---

## Phase 18 归档摘要（2026-06-20 ~ 08-25，已关闭）

第一~七批全部完成并 push：P0 精度链路、P1+P2 三语言 py/go/java CPG 可达性端到端接通、P3 嵌套 sink 进真实 CFG、P4 语言收敛、P5 续扫完整、P6 证据门改读证据结论+gatekeeper 接线、P7 可靠性+C6 引擎级 checkpoint(Tier1/Tier2)、P8 测试真实性。同日(2026-08-25)完成全量体检修复四批。test_l3 全绿 **2079 passed / 0 failed**。详见 `change-log.md` 2026-08-25 各条。

> 以下为 Phase 18 执行期历史记录（供参考，进度以顶部为准）

