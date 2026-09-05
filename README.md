# DeepVuln

> 多层智能漏洞挖掘系统 —— AI 驱动的高精度代码安全分析平台
> L1 情报层 + L3 分析层 + 共享 ScanPipeline 编排 + Web 管理平台

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109%2B-009688)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#-许可证)

---

## 目录

- [项目简介](#-项目简介)
- [系统架构](#-系统架构)
- [扫描流水线](#-扫描流水线10-阶段)
- [扫描引擎](#-扫描引擎)
- [攻击面驱动与任务化审计](#-攻击面驱动与任务化审计)
- [CPG 与可达性分析](#-cpg-与可达性分析)
- [可利用性验证与裁决](#-可利用性验证与裁决)
- [语言支持](#-语言支持)
- [Web 平台](#-web-平台)
- [快速开始](#-快速开始)
- [配置参考](#-配置参考)
- [基准评测](#-基准评测)
- [开发指南](#-开发指南)
- [文档索引](#-文档索引)
- [路线图](#-路线图)

---

## 🎯 项目简介

DeepVuln 是一个**多层智能漏洞挖掘系统**，以 **AI Agent 为主、SAST 工具为辅**，实现**攻击面驱动**与**可利用性优先裁决**。它不是一个"跑完工具就堆告警"的扫描器，而是一条把「情报 → 多引擎检测 → 证据验证 → 裁决排序」串成完整链路的分析平台。

> **部署形态**：本项目为 **Web 服务**（FastAPI + Celery + PostgreSQL + Redis + React 前端），通过 Web API 提交与管理扫描。**CLI 已移除**（2026-08 体检审计 B2）。

### 核心理念

| 理念 | 含义 |
|------|------|
| **攻击面驱动扫描** | 规则执行与审计焦点由项目真实特征决定（有无 HTTP 入口、有无认证机制），而不是对所有文件无差别跑规则 |
| **可利用性优先裁决** | 不可利用的发现不允许标记 confirmed；EXPLOITABLE 必须有 confirming 级硬证据 |
| **精度优先于召回** | 宁可漏报，不可误报；拿不准的进"待审查队列"而不是混进报告 |
| **LLM 智能决策** | 让 LLM 决定 CodeQL 扫描语言等策略，确定性兜底保证可用性 |

### 精度现状（mini 基准，9 例三语言靶场）

| 轮次 | TP | FP | 精确率 P | 召回率 R | F1 |
|------|----|----|---------|---------|----|
| 首轮基线（run2） | 9 | 21 | 0.300 | 1.000 | 0.462 |
| 修复批后（run3） | 9 | 10 | 0.474 | 1.000 | 0.643 |
| 任务化+门控后（run5） | 9 | 6 | **0.600** | **1.000** | **0.750** |

> run5 数字为基准匹配器修复后的重评口径（safe 样本零 FP 需扣除 4 条）；详见 [基准评测](#-基准评测) 与 `docs/ai/change-log.md`。

---

## 🏗️ 系统架构

```
┌─────────────────────────────────────────────────────────────────────┐
│                         DeepVuln 架构                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  Web 平台层 (src/web)                                        │    │
│  │  • FastAPI REST API (/api/v1)      • React 18 前端 (Vite)    │    │
│  │  • WebSocket 实时进度 (Redis 桥)   • Celery Worker 异步扫描  │    │
│  │  • JWT / API Key 认证              • PostgreSQL + Alembic    │    │
│  │  • ScanOrchestrator 编排           • Checkpoint 断点续扫     │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                              ↓                                       │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  共享编排层 (src/layers/pipeline)                            │    │
│  │  ScanPipeline：10 阶段有序执行 + 阶段级 checkpoint            │    │
│  │  + ProgressSink 进度广播（CLI rich / Web WebSocket 双适配）   │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                              ↓                                       │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  L1 情报层 (src/layers/l1_intelligence)                      │    │
│  │  • 源码获取 (git/zip/local)  • 技术栈识别  • 代码结构解析     │    │
│  │  • 攻击面探测 (AST+regex+LLM 兜底)  • 任务规划 (TaskPlanner)  │    │
│  │  • 依赖扫描 (8 生态)  • 构建配置/Secrets  • 威胁情报 (CVE)    │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                              ↓                                       │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  L3 分析层 (src/layers/l3_analysis)                          │    │
│  │  ┌───────────┬───────────┬───────────┬─────────────────┐    │    │
│  │  │ Semgrep   │ CodeQL    │ AST Engine│ OpenCode Agent  │    │    │
│  │  │ 模式匹配   │ 数据流    │ tree-sitter│ LLM 任务池审计  │    │    │
│  │  └───────────┴───────────┴───────────┴─────────────────┘    │    │
│  │         + CPG 可达性 / 污点追踪 / 攻击路径搜索                │    │
│  │                              ↓                                │    │
│  │  ┌───────────────────────────────────────────────────────┐  │    │
│  │  │  可利用性验证：多维评分 + 证据门 + 对抗辩论(攻/防/裁判) │  │    │
│  │  └───────────────────────────────────────────────────────┘  │    │
│  │                              ↓                                │    │
│  │  ┌───────────────────────────────────────────────────────┐  │    │
│  │  │  裁决融合：去重 → 证据强度 → 可利用性优先裁决 → 终评分  │  │    │
│  │  └───────────────────────────────────────────────────────┘  │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                              ↓                                       │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  报告层：JSON / CSV / PDF 导出 • 可利用性优先排序            │    │
│  │         • 证据质量标注 • 逐阶段 Token 统计                    │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```

> **架构说明**：扫描编排由共享的 `src/layers/pipeline/`（`ScanPipeline`）统一驱动——Web 的 `ScanOrchestrator` 注入与 CLI 时代相同的 phase runner，仅进度/检查点适配器不同。可利用性裁决采用**证据把关**（EXPLOITABLE 须有 CodeQL 数据流 / 污点可达等 confirming 级证据，攻击面标签不可单独确认）。跨层共享的适用性门控、规则门控、终评分等放在 `src/core/`。

---

## 🔄 扫描流水线（10 阶段）

一次扫描由 `ScanPhase` 枚举定义的 10 个有序阶段组成（`src/layers/pipeline/phases.py`，顺序即权威执行序）：

| # | 阶段 | 内容 | Checkpoint |
|---|------|------|:---:|
| 1 | `L1_PREPARATION` | 源码获取（git clone / zip 解压 / 本地目录挂载）、技术栈识别、攻击面探测、任务规划 | ✅ |
| 2 | `SOURCE_PREPARATION` | 源码路径归一化、文件准入（FileFiltering） | ✅ |
| 3 | `ENGINE_SELECTION` | 引擎选择（LLM 决策 CodeQL 语言，确定性兜底） | ✅ |
| 4 | `ENGINE_EXECUTION` | 四引擎并行执行；**引擎级增量存档**（CodeQL 跑完即存档，崩溃恢复不重跑） | ✅ |
| 5 | `EXPLOITABILITY_VERIFICATION` | 可利用性验证（默认单轮 Round-4；`enable_full_rounds=true` 走完整四轮审计） | ✅ |
| 6 | `LOGIC_VULN_DISCOVERY` | 可选：AI 逻辑漏洞补漏（E5，越权/IDOR/业务逻辑，低置信信号单独标注） | ✅ |
| 7 | `ADJUDICATION` | 语义去重 → 证据强度计算 → 可利用性优先裁决 → 全局一致性校验 → 终评分 | ✅ |
| 8 | `ADVERSARIAL` | 可选：对抗辩论精验（`adversarial=true`） | ✅ |
| 9 | `RESULT_MERGE` | 结果合并、DB 去重落库（恢复不翻倍） | ✅ |
| 10 | `TOKEN_STATS` | 逐阶段 Token 用量统计 | ✅ |

**断点续扫**：每个阶段完成后持久化 checkpoint 摘要（`CheckpointSink` 协议，Web 侧由 `checkpoint_service` 实现）。pause/revoke 语义正确——暂停真停 Celery 任务；resume 恢复技术栈/攻击面/已完成引擎/已完成 Agent 任务等状态，跳过已完成阶段与引擎，不重复落库。Agent 任务池另支持**任务级 checkpoint**（中途被杀只重跑剩余任务，实测 50s → 16s）。

---

## 🔧 扫描引擎

四大引擎通过 `EngineRegistry` 注册（`src/layers/l3_analysis/engines/`）：

| 引擎 | 技术 | 用途 |
|------|------|------|
| **Semgrep** | 模式匹配 + AST 语义 | 快速扫描已知漏洞模式；官方规则集（`--config auto`：security / owasp-top-ten / cwe-top-25 / secrets）+ 本地自定义规则 |
| **CodeQL** | 数据流分析 | 污点追踪、深层语义分析；带健康管理与 fail-safe 降级（CodeQL 挂了主流程不挂） |
| **AST Engine** | Tree-sitter 多语言解析 | 结构级检测：危险 API / 加密误用 / 反序列化 / 框架误用；YAML 规则驱动，内置 CFG/CPG 可达性 |
| **OpenCode Agent** | LLM (GPT / GLM / DeepSeek 等 OpenAI 兼容端点) | 业务逻辑与上下文理解；**任务池模式**执行攻击面切片出的审计任务，结构化上下文（调用链/依赖/数据流标记） |

**Semgrep 前置降噪四件套**（`src/core/`）：

- `rule_gating.py` — 按技术栈/攻击面动态筛选规则集（目标：执行前降噪 40%+）
- `rule_ast_validator.py` — 拒绝纯字面量匹配的规则，只放行有 AST 语义结构的规则
- `file_filtering.py` — 文件级 include/exclude（永不扫 markdown、排除依赖目录、语言精确匹配）
- `finding_budget.py` — 三级熔断（每规则 ≤50 / 每文件 ≤80 / 总量 ≤1000），防误报雪崩

**Agent 任务池**（P-A1，借鉴腾讯 Codebuddy Security）：`TaskPlanner` 把攻击面入口点按模块聚成 ≤`max_tasks` 个风险语义任务（`<模块>-<风险动词>`，如 `api-auth-unauthorized_access`），Agent 以有界并发（`task_concurrency`）逐任务聚焦审计，单任务失败隔离、支持断点续跑。

---

## 🗺️ 攻击面驱动与任务化审计

### 攻击面探测（L1）

`attack_surface/` 三路探测，产出 `AttackSurfaceReport`（入口点 + 类型 + 置信度）：

- **AST 检测器**（tree-sitter）：Python（flask/fastapi/stdlib）、Java（spring/stdlib/Servlet）、Go（gin/echo/stdlib）
- **规则检测器**：HTTP（含 express/custom）、RPC（dubbo/grpc/thrift）、MQ/定时（kafka/rabbitmq/redis/cron）
- **LLM 兜底**（`llm_detect=true`）：两阶段探测（先选文件再找入口点），覆盖 HTTP/RPC/gRPC/MQ/Cron/WebSocket/CLI，不受框架清单限制

### 适用性门控（P-A2）

`src/core/applicability_gate.py`：扫描前按**确定性信号**（攻击面 + 技术栈 + 轻量探针）逐漏洞类判断"这个项目有没有此类漏洞的前提条件"——无认证机制就不做 IDOR 审计、无 HTTP 面就砍掉 SSRF 焦点。**fail-open** 设计（置信度不足即放行），被裁剪类的 finding 进待审查队列（`include_gated_findings=true` 可保留）。

---

## 🧠 CPG 与可达性分析

代码属性图（CPG）链路把"这个 sink 用户能不能摸到"变成可验证的路径问题：

```
tree-sitter AST 图 + 调用图 (call_graph/builders: python/go/java)
        ↓ 融合
CPG (engines/ast_engine/cpg/builder.py)
        ↓ 语言 provider 路由 (python/go/java/js)
AttackPathFinder BFS (path_finder/finder.py)
  • 入口点 → 危险 sink 攻击路径搜索
  • CFG 可达性验证（条件分支死代码不可达）
  • 路径 sanitizer 检测（transform/type 分析两级）
        ↓
AttackPath（entry_point / sink / path / reaches_sink / sanitizers）
  → 写入 Finding.cpg_path → 供多维评分 reachability/taint 维度消费
```

另有 `taint_tracker.py` 反向污点分析（sink→source 反推 + 路径 sanitizer 识别）与标准化污点报告模型（`taint_report.py`：Source→Propagation→Sanitizer?→Sink）。

---

## ⚖️ 可利用性验证与裁决

### 验证路径

- **默认路径**（单轮）：引擎产出后走 **Round-4 可利用性验证**（`verification_service`：CodeQL 数据流 + 攻击面 + 多维评分，`llm_verify=true` 时 LLM 助评），结论回写 finding 后进入裁决。
- **完整四轮审计**（实验性，`enable_full_rounds=true`）：`RoundController` 编排 Round 1-4（攻击面侦察 → CodeQL 深度数据流 → 多源证据关联 → 可利用性验证与严重度校准），带早停决策；任何失败自动回退单轮路径。
- **对抗辩论**（`adversarial=true`）：Attacker（构造 PoC 证明可利用）/ Defender（找 sanitizer 与防御机制）/ Arbiter（终审）多轮辩论（默认最多 5 轮，单轮超时可配）；`VerificationGatekeeper` 先做准入分诊（强证据自动确认 / 明显误报自动拒绝），省约 40% 验证 LLM 调用；辩论 prompt 注入按漏洞类型的攻防策略知识（`strategy_library.py`）。

### 证据门与多维评分

`scoring/multi_dim_scorer.py` 融合 4 维证据（codeql / reachability / taint_tracking / attack_surface），证据分两级：

- **confirming**（数据流级）：如 CodeQL 同时报出 source→sink 完整路径、taint 判定可利用
- **supporting**（可达级）：攻击路径可达但未经数据流确认

**EXPLOITABLE 必须 ≥1 个 confirming 维度**（`require_confirming_for_exploitable`，默认开）；只有 supporting 判 CONDITIONAL；attack_surface 维度只是标签，不可单独确认。

### 裁决与终评分

- `adjudication.py` — 可利用性优先裁决：NOT_EXPLOITABLE 无条件压制；UNLIKELY+HIGH/CRIT 降级 conditional；EXPLOITABLE+HIGH/CRIT 才判 exploitable
- `consistency.py` — 裁决后全局一致性校验（同漏洞状态不得冲突、exploitable 必须 severity≥MEDIUM 等 7 条规则），违规报错不静默修复
- `evidence_calculator.py` — 证据强度（STRONG→SPECULATIVE），内嵌**反幻觉检查**（file_exists / code_authentic / line_valid / tech_stack_match）
- `final_score.py` — 统一终评分：**severity 40% + exploitability 40% + confidence 20%**，再乘目录可信度乘数（生产代码 1.0 / 测试 0.3 / 样例 0.1，可配），用于跨引擎可比排序

---

## 🌐 语言支持

| 层级 | 语言 | 覆盖 |
|------|------|------|
| **一等深度支持** | Python、Java、Go | 全链路：攻击面 AST 检测 / 自定义 semgrep 规则 / 自定义 CodeQL 查询 / AST 规则+CFG / 调用图 / CPG 攻击路径 / 污点 |
| **部分支持** | JavaScript / TypeScript | AST 引擎解析、CFG、JS CPG provider、semgrep 官方 auto 规则（无本地自定义规则、调用图 builder 未接入） |
| **声明性支持** | C/C++、C#、Ruby、PHP、Rust、Kotlin、Scala、Swift 等 | 仅 semgrep / CodeQL 官方规则层面（CodeQL 自定义查询另有 javascript） |

> C/C++ 的 AST/CPG 深度支持已于 Phase 18 明确放弃（语言收窄决策）。

---

## 💻 Web 平台

### 功能页面（React 18 + TypeScript + Vite + Tailwind + Radix UI，中文界面，含 i18n en）

仪表盘（趋势/近期活动）· 扫描任务（创建/进度/暂停/恢复/取消）· 扫描详情（逐阶段进度/引擎状态/Agent 对话实时流）· 漏洞列表（状态人工复核）· 报告导出 · 设置（LLM 配置/系统配置/API 密钥）

### API 一览（`/api/v1`，运行时文档见 `/docs` · OpenAPI）

| 分组 | 主要端点 |
|------|---------|
| `POST /scans` · `/scans/upload-zip` | 创建扫描（source_type：`local` / `git` / `zip`） |
| `POST /scans/{id}/start` · `/pause` · `/resume` · `/cancel` | 扫描生命周期 |
| `GET /scans/{id}/progress` · `/phases` · `/events` · `/current-file` | 实时进度（含 Agent 对话流） |
| `GET /scans/{id}/findings` · `PATCH /findings/{fid}/status` | 结果与人工复核 |
| `GET /scans/{id}/report` · `/report/csv` · `/report/pdf` | 报告导出 |
| `GET /scans/{id}/adversarial-debate` · `/token-usage` · `/incremental-stats` | 对抗辩论 / Token 统计 / 增量统计 |
| `GET /stats/dashboard` · `/vulnerability-trends` · … | 仪表盘统计 |
| `/llm-configs`（CRUD + validate/models/detect-context） | LLM 配置管理（区分 `agent_scan` / `verification` 用途） |
| `/auth/login` · `/auth/change-password` · `/auth/me` | 认证 |
| `WS /ws/{scan_id}` | 实时事件推送 |

**WebSocket 事件**：`phase_start` / `phase_complete` / `progress` / `finding_new` / `adversarial_round` / `scan_complete` / `scan_failed` / `scan_paused`。Celery worker 经 **Redis Pub/Sub 桥**跨进程转发事件到 WS 客户端（多容器部署关键链路）。

**认证**：JWT Bearer（首次启动播种默认管理员 **admin / deepvuln**，强制首登改密）；可选 `X-API-Key`（`DEEPVULN_API_KEYS`）；`DEEPVULN_SECURITY_AUTH_ENABLED=false` 进入 dev 模式放行。WS 握手用 query 参数 `?token=<JWT>` 或 `?api_key=`。

**其他能力**：基于文件哈希的**增量扫描**（`incremental=true` + `base_ref`/`head_ref`）、pause/resume/cancel、逐阶段 Token 用量与预算、防 zip-slip 安全解压、local 扫描路径校验（敏感系统路径黑名单 + 可选 `DEEPVULN_WEB_LOCAL_SCAN_ROOTS` 白名单）。

---

## 🚀 快速开始

### 方式一：Docker Compose（推荐）

```bash
git clone https://github.com/LuckVd/DeepVuln.git
cd DeepVuln

# 必需：生产 JWT 密钥（未设置容器拒绝启动）
echo "DEEPVULN_SECURITY_JWT_SECRET=$(openssl rand -hex 32)" > .env

# LLM 密钥（或在 Web UI 设置页配置）
echo "OPENAI_API_KEY=your-api-key" >> .env

# 启动完整容器栈：PostgreSQL + Redis + Celery Worker + Web API
docker compose -f docker-compose-web.yml up -d

# 健康检查
curl http://localhost:8000/health
```

> 主机已有 PostgreSQL/Redis 时改用 `docker-compose-web-host.yml`（host 网络模式，只容器化 worker 与 API）。
> 注意：根目录的 `docker-compose.yml` / `-china.yml` / `-tun.yml` 已废弃（围绕已移除的 CLI 编写），仅作构建参数参考。

**镜像选择**：`Dockerfile`（完整版，内置 CodeQL 2.25.1 + Go/JDK/Maven/Gradle/.NET/Node 等多语言工具链）与 `Dockerfile.lite`（精简版，仅 web 运行时 + 基础工具，不含 CodeQL，适合网络受限环境，内置清华 PyPI 镜像）。

### 提交第一次扫描

```bash
# 1) 登录拿 token（默认账号 admin / deepvuln，首登强制改密）
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"deepvuln"}' | jq -r .access_token)

# 2) 创建并启动扫描（本地目录）
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "my-first-scan",
    "source_type": "local",
    "source_path": "/path/to/source",
    "scan_type": "full"
  }'

curl -X POST http://localhost:8000/api/v1/scans/{scan_id}/start \
  -H "Authorization: Bearer $TOKEN"

# 3) 观察进度 / 获取结果
curl http://localhost:8000/api/v1/scans/{scan_id}/progress -H "Authorization: Bearer $TOKEN"
curl http://localhost:8000/api/v1/scans/{scan_id}/findings  -H "Authorization: Bearer $TOKEN"
```

**ScanConfig 常用项**（完整定义见 `src/web/models/schemas.py`）：

| 键 | 默认 | 说明 |
|----|------|------|
| `engines` | `["semgrep","codeql","agent","ast"]` | 参与引擎 |
| `llm_verify` | `true` | 可利用性验证（LLM 助评） |
| `enable_full_rounds` | `false` | 完整四轮审计（实验性） |
| `adversarial` | `false` | 对抗辩论精验（`adversarial_max_rounds` / `adversarial_round_timeout`） |
| `logic_vuln` | `false` | AI 逻辑漏洞补漏（越权/IDOR，低置信单独标注） |
| `task_split` | `true` | Agent 任务池审计（无入口点自动回退扁平扫描） |
| `task_concurrency` / `max_tasks` | `2` / `8` | 任务池并发与上限 |
| `applicability_gate` | `true` | 适用性门控（fail-open） |
| `incremental` + `base_ref`/`head_ref` | `false` | 增量扫描 |
| `llm_detect` | `false` | LLM 兜底攻击面探测 |
| `agent_max_files` | `50` | Agent 分析文件预算 |

### 前端开发模式

```bash
cd src/web/frontend
npm install
npm run dev        # Vite dev server: http://localhost:5173，/api 代理到 localhost:8000
npm run build      # 生产构建 (tsc && vite build)
```

> 当前容器栈只部署 API（8000 端口）；前端开发期由 Vite dev server 代理访问。

### 裸机部署（主机直跑）

```bash
pip install -e ".[web,analysis]"
cp .env.web.example .env   # 按注释填写（JWT secret 必填）

./start-web.sh             # 检查 PG/Redis → 建库 + alembic upgrade head → 起 celery worker + uvicorn
# 或手动：
alembic upgrade head
python -m celery -A src.web.tasks.scan_tasks worker -l info -Q scan --concurrency=2
python -m uvicorn src.web.main:app --host 0.0.0.0 --port 8000
```

---

## ⚙️ 配置参考

### 环境变量（pydantic-settings，完整清单见 `.env.web.example` 与 `src/web/core/config.py`）

| 分组 | 变量 | 说明 |
|------|------|------|
| 数据库 | `DEEPVULN_DB_URL` | PostgreSQL 连接串（默认 `postgresql+asyncpg://deepvuln:deepvuln@localhost:5432/deepvuln`）。⚠️ `DATABASE_URL` 不生效 |
| 队列 | `CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` / `CELERY_REDIS_URL` | Redis（结果直写数据库，backend 仅形式占位；`CELERY_REDIS_URL` 未设时回退 broker） |
| LLM | `OPENAI_API_KEY` / `OPENAI_BASE_URL` | OpenAI 兼容端点（openai / azure / ollama / custom 均走此协议）；推荐在 Web UI 中按用途配置多套 |
| 安全 | `DEEPVULN_SECURITY_JWT_SECRET` | **生产必填**，保持默认值时服务拒绝启动 |
| 安全 | `DEEPVULN_SECURITY_AUTH_ENABLED` / `_DEV_MODE` / `_API_KEY_ENABLED` / `DEEPVULN_API_KEYS` | 认证开关与 API Key（逗号分隔） |
| 安全 | `DEEPVULN_SECURITY_RATE_LIMIT_ENABLED`（默认 false）等 | slowapi 限流 |
| Web | `DEEPVULN_WEB_HOST/PORT/WORKERS`、`_UPLOAD_DIR`、`_MAX_UPLOAD_MB`、`_LOCAL_SCAN_ROOTS` | 服务参数与 local 扫描白名单 |
| 其他 | `DEEPVULN_LLM_TRACE`、`DEEPVULN_LOGGING_FILE/LEVEL`、`APT_MIRROR` | LLM 报文追踪 / 日志 / 镜像源 |

### 内部配置（`config.example.toml` → 复制为 `config.local.toml`）

用户级配置已迁移到 Web UI 与环境变量；TOML 保留扫描内部行为配置：

- `[directory_classification]` — 目录可信度分类（production/test/sample/fixture/challenge）与打分乘数
- `[database]` — 威胁情报本地库（CVE/PoC 同步）
- `[logging]` — 日志级别与文件

---

## 📊 基准评测

`benchmarks/`（Phase 19 立项）为 py/go/java 检测链路提供可复现的 P/R/F1 数字。

```
benchmarks/
├── mini/                       # 9 例三语言靶场（进 git）：每例 vuln/ + safe/ 成对
│   ├── truth.json              #   机器可读真值（CWE / sink 注释 / 类型 token）
│   └── {python,go,java}/...    #   sqli · cmdi · eval/ssrf/crypto
├── owasp_subset_manifest.json  # OWASP Benchmark 分层抽样 150 例（75 正 / 75 负）
├── fetch.sh                    # 拉取第三方靶场（SecurityEval / go-test-bench / django-nv / owasp-benchmark / findsecbugs）
└── eval/
    ├── run_benchmark.py        # --target {mini,owasp-subset,...} --mode {api,selfcheck}
    ├── compare_runs.py         # 跨 run 对比（P/R/F1 + FP 构成）
    └── seed_llm_config.py      # 给 API 模式播种 LLM 配置
```

```bash
# 离线自检模式（对真值，不依赖部署）
python benchmarks/eval/run_benchmark.py --target mini --mode selfcheck --tag my_run

# API 模式（走部署好的 Web 服务）
python benchmarks/eval/run_benchmark.py --target mini --mode api --tag my_run
```

最新 mini 基线（run5，任务化 + 门控生效后，匹配器修正口径）：**TP=9 · FP=6 · P=0.60 · R=1.000 · F1=0.75**，三语言召回均 1.0，单轮全链路 token ≈106K。历次 run 对比与 FP 构成分析见 `docs/ai/change-log.md` 与 `benchmarks/results/`（results 不进 git）。

---

## 🧪 开发指南

### 安装

```bash
git clone https://github.com/LuckVd/DeepVuln.git
cd DeepVuln
pip install -e ".[web,analysis,dev]"    # web 运行时 + semgrep + 测试工具
```

### 测试

```bash
pytest tests/unit/test_l3        # L3 分析层（最大基线）
pytest tests/unit/test_web       # Web 层
pytest                           # 全量（155 个测试文件 / ~3300 用例）
pytest --cov=src --cov-report=html
```

> 部分用例依赖本机 `git` 可执行与数据库环境；权威基线状态见 `docs/ai/change-log.md`。

### 代码质量

```bash
ruff check src/ --select F       # Lint
ruff format src/                 # 格式化
mypy src/                        # 类型检查
```

### 项目结构

```
DeepVuln/
├── src/
│   ├── core/                        # 跨层共享：适用性门控 / 规则门控 / 文件过滤 /
│   │                                #   finding 熔断 / 终评分 / CodeQL 健康 / 共享模型
│   ├── models/                      # 资产源与工作空间模型（fetcher / workspace）
│   ├── layers/
│   │   ├── pipeline/                # ScanPipeline：10 阶段编排 + checkpoint + 进度协议
│   │   ├── l1_intelligence/         # 情报层
│   │   │   ├── attack_surface/      #   攻击面探测（AST/规则/LLM）+ task_planner
│   │   │   ├── tech_stack_detector/ #   技术栈识别
│   │   │   ├── code_structure/      #   tree-sitter 代码结构
│   │   │   ├── dependency_scanner/  #   8 生态依赖扫描
│   │   │   ├── build_config/        #   CI/CD 构建配置 + Secrets 检测
│   │   │   └── threat_intel/        #   CVE/PoC 情报
│   │   └── l3_analysis/             # 分析层
│   │       ├── engines/             #   semgrep / codeql / ast_engine(含 cpg/cfg) / opencode_agent
│   │       ├── rounds/              #   四轮审计 RoundController（1 侦察→2 数据流→3 关联→4 验证）
│   │       ├── scoring/             #   多维评分 + confirming/supporting 证据门
│   │       ├── verification/        #   对抗验证（攻/防/裁判）+ gatekeeper + 策略库
│   │       ├── call_graph/          #   py/go/java 调用图 + 可达性 + 污点追踪
│   │       ├── decision/            #   LLM CodeQL 语言决策
│   │       ├── build/               #   CodeQL 构建子系统
│   │       ├── adjudication.py      #   可利用性优先裁决
│   │       ├── consistency.py       #   全局一致性校验
│   │       ├── evidence_calculator.py  # 证据强度 + 反幻觉检查
│   │       ├── deduplicator.py      #   AST 语义去重 + LLM 聚类去重
│   │       ├── prompts/             #   审计/对抗/逻辑漏洞 prompt 库
│   │       └── methodology/         #   业务逻辑审计方法论 + wooyun 案例库
│   └── web/                         # Web 平台层
│       ├── api/v1/                  #   REST 路由（scans/stats/llm-configs/auth/system）
│       ├── api/websocket.py         #   WS 实时推送（Redis Pub/Sub 桥）
│       ├── core/                    #   config（pydantic-settings）/ security / celery_app / limiter
│       ├── models/                  #   SQLAlchemy 模型 + Pydantic schemas
│       ├── repositories/            #   数据访问层
│       ├── services/                #   scan_orchestrator(编排) / scan_executor(生命周期) /
│       │                            #   checkpoint_service / progress_broadcaster / adversarial_service /
│       │                            #   adjudication_service / report_service / incremental_scan / ...
│       ├── tasks/                   #   Celery 任务（execute_scan_task）
│       └── frontend/                #   React 18 + TS + Vite + Tailwind
├── rules/                           # 自定义规则（小而精的种子集，量大依赖官方规则集）
│   ├── semgrep/                     #   go/java/python 自定义 yaml
│   ├── codeql/                      #   go/java/javascript/python CustomSecurity.ql
│   └── ast_query/                   #   23 个 tree-sitter 查询规则（dangerous_api/crypto/deserialization/framework）
├── benchmarks/                      # 评测基建（mini 靶场 + OWASP 子集 + runner）
├── tests/                           # unit（16 组）/ integration
├── docs/                            # 文档（docs/ai 为 AI 工作流状态中枢）
├── migrations/                      # Alembic（7 个版本）
├── Dockerfile / Dockerfile.lite     # 完整镜像（含 CodeQL）/ 精简镜像
├── docker-compose-web.yml           # Web 容器栈（PG + Redis + worker + API）
├── start-web.sh / start-all.sh      # 裸机启动脚本
├── config.example.toml              # 内部行为配置示例
└── pyproject.toml                   # 项目元数据与依赖
```

---

## 📚 文档索引

| 文档 | 内容 |
|------|------|
| [docs/ai/current-goal.md](docs/ai/current-goal.md) | 当前目标与进度快照（新会话/新人先看这个） |
| [docs/ai/roadmap.md](docs/ai/roadmap.md) | 长期路线图（Phase 1 → N） |
| [docs/ai/change-log.md](docs/ai/change-log.md) | 详细变更日志（含每批修复与基线数字） |
| [docs/ai/benchmark-vs-codebuddy.md](docs/ai/benchmark-vs-codebuddy.md) | 与腾讯 Codebuddy Security 的八维对标分析 |
| [docs/ai/audit-2026-08-25-findings.md](docs/ai/audit-2026-08-25-findings.md) | 全量体检审计发现与修复记录 |
| [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) | CLI 子进程 → 协程编排架构迁移说明 |
| [docs/docker.md](docs/docker.md) / [docs/docker-china-setup.md](docs/docker-china-setup.md) | 部署指南 / 国内环境部署 |
| [docs/architecture/web-resume-plan.md](docs/architecture/web-resume-plan.md) | Web 前后端 + 断点续扫架构规划 |

---

## 📈 路线图

| 里程碑 | 能力 | 状态 |
|--------|------|------|
| v0.1 – v0.8 | L1/L3 基础能力、多轮审计、精度重构、AST Engine、前置防误报 | ✅ done |
| v0.9 | CPG 基础、证据门与统一打分、断点续扫 | ✅ done |
| Phase 17 – 18 | 精度链路接通、三语言可达性补齐、续扫可靠性 | ✅ done |
| 体检修复（2026-08） | 死代码清理 ~8000 行、web-only 转型、检测失效修复 | ✅ done |
| Phase 19 | 基准评测闭环（P/R/F1）、CPG 入口层根因修复 | ✅ done |
| Phase 20 | 攻击面任务化（P-A1）+ 适用性门控（P-A2） | ✅ done |
| v1.0 | 企业稳定版（前端生产部署链路、多租户加固） | 🚧 todo |

---

## 🤝 贡献

欢迎贡献！请遵循以下步骤：

1. Fork 本仓库
2. 创建特性分支（`git checkout -b feature/AmazingFeature`）
3. 提交更改（`git commit -m 'Add some AmazingFeature'`）
4. 推送到分支（`git push origin feature/AmazingFeature`）
5. 开启 Pull Request

> 开发前建议阅读 `docs/ai/constraints/` 与 `CLAUDE.md`（AI 工作流命令约定）。

---

## 📄 许可证

本项目采用 MIT 许可证。

---

**DeepVuln** - 让漏洞挖掘更智能、更精准
