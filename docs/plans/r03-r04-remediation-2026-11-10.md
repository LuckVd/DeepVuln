# R03/R04 最小安全修复记录

日期：2026-11-10。范围：当前工作区，未提交；不包含 benchmarks 用户已有改动。

## 本次完成的行为修改

- 调用图和函数内正则仍用于发现线索、构造上下文和排序，但不能确认漏洞或证明净化有效。
- 每条调用路径保留自己的疑似净化器，不汇总其他分支的净化证据。路径遍历有确定顺序、深度和状态预算；循环、缺失节点、超预算及不支持的语义保留局限和 unknown。
- 评分和证据语义分离：高分不能凭空确认，低分不能证明安全；来自同一调用图的可达性与污点线索不重复计为独立证据。已验证工具路径也不会被缺失的启发式调用边或相应低分抵消。
- 引入 evidence_schema_version=2。内部 CodeQL SARIF 适配器仅对明确支持的安全污点规则生成规范化记录，保留单个 thread flow、source/sink、规则、工具版本、证据 ID 和引用文件哈希；不同 thread 不拼接成一条数据流。
- 确认前检查规则/漏洞类别与具体 sink 位置匹配；邻近行、同文件的其他漏洞不能借用确认。未知规则、缺少工具版本、无效路径及冲突净化信息保留待审查。
- Round-4 主路径、静态与污点 fallback、LLM 输出、最终裁决、缓存状态读取、验证 gatekeeper、报告和数据库状态映射使用相同证据门。
- LLM 辩论的原始判断保留为 model_assessment；没有合格证据时，API 与完成事件不能显示已确认或已排除。
- NEEDS_REVIEW/UNLIKELY 不再映射为不可利用；未验证的“没有入口/可信输入”不再据此降低严重性。
- checkpoint 恢复时重新检查旧自动结论和引用源码：不兼容或失效的证据标为待重新验证，保留原结论与路径作为审计信息；不能靠旧 dataflow_backed 标记恢复确认。

## 预期影响

- 原先仅凭调用关系、正则共现、高分、PoC 描述或模型判断确认的结果会转为 conditional/needs_review。
- 仅凭疑似净化、低分或未找到入口排除的结果会保留待审查。
- 有合格 CodeQL 污点路径的结果仍可确认；扫描引擎、调用图和 LLM 没有删除。
- 不修改人工复核数据库记录，不批量覆盖既有管理员或用户数据。数据库里已经存储的历史结论不会被本补丁自动全量重写，应重新验证后再使用新口径。
- 这是源码补丁；没有重启或部署正在运行的业务服务。

## 边界与后续任务

本次是整改清单中的最小安全修复，不代表完整的自研污点验证器已经实现。

- 尚未实现可证明全部相关路径安全的自动反证验证器，因此本次不允许凭启发式自动排除。有效净化仍可作为人工审计线索。
- 尚未实现完整 AST/CFG、赋值 kill、别名、跨函数参数/返回值绑定和各语言的上下文相关 sanitizer 模型。
- CodeQL 路径是工具模型下的静态证据，不等于运行时复现或形式化证明。仅明确支持的规则进入确认门，其余规则仍正常报告为待审查。
- 当前快照校验绑定证据引用文件，不是整个仓库、依赖及配置的完整快照；完整 PreparedSource/commit 生命周期仍属于 R05。内容哈希用于完整性检查，不是对不可信输入的密码学认证；规范化记录只由内部工具适配器产生，不能把外部 JSON 或 LLM 输出当作该适配器。
- 不声称已完成真实外部 LLM、真实 CodeQL 运行或所有部署形态的端到端验收。

## 验证记录

先添加回归测试，确认旧逻辑失败，再实施修复。旧代码阶段复现了启发式自动确认、分支证据污染/缺少隔离元数据、低分误排除、旧标记/模型输出绕过裁决和状态映射问题。

针对性离线测试覆盖：常量实参、source 后覆盖、source 晚于 sink、路径独立与遍历顺序、共享 caller、循环/缺失节点/预算、假净化、旧标记、LLM 正反结论、报告/API/数据库映射、CodeQL 规则与 sink 匹配、独立 SARIF thread、源码变更和 checkpoint 恢复。另包含真实生产类方法链：SARIF 解析 → Round-4 → 最终裁决 → 报告 → checkpoint 序列化/恢复 → 数据库状态映射，同时保留有效正例和失效快照反例。

最终相关离线回归：**786 passed，2 条现有 Pydantic 配置弃用警告**。这是选定的相关测试，不是全量测试或真实部署验收。

```bash
.venv/bin/python -m pytest \
  tests/unit/test_l3/test_taint_tracker.py \
  tests/unit/test_l3/test_p5_01c_e2e.py \
  tests/unit/test_l3/test_call_graph.py \
  tests/unit/test_l3/test_scoring \
  tests/unit/test_l3/test_taint_scorer_availability.py \
  tests/unit/test_l3/test_evidence_policy.py \
  tests/unit/test_l3/test_evidence_safety.py \
  tests/unit/test_l3/test_evidence_lookup_regressions.py \
  tests/unit/test_l3/test_adjudication.py \
  tests/unit/test_l3/test_verification_gatekeeper.py \
  tests/unit/test_l3/test_reporting.py \
  tests/unit/test_l3/test_round_four_llm.py \
  tests/unit/test_l3/test_round_four_codeql.py \
  tests/unit/test_l3/test_codeql_sarif_dataflow.py \
  tests/unit/test_l3/test_codeql_engine.py \
  tests/unit/test_l3/test_rounds.py \
  tests/unit/test_l3/test_consistency.py \
  tests/unit/test_l3/test_adversarial_e2e.py \
  tests/unit/test_l3/test_adversarial_verifiers.py \
  tests/unit/test_l3/test_adversarial_models.py \
  tests/unit/test_web/test_orchestrator_task_checkpoint.py \
  tests/unit/test_web/test_finding_status_derivation.py \
  tests/unit/test_web/test_adversarial_timeout.py -q
```

新增证据策略模块与新增回归文件通过 Ruff；`git diff --check` 通过。修改的运行时模块按 F/E9 与 HEAD 基线对照没有新增诊断；已有未使用变量/导入等基线问题未在本次顺手清理。

独立复核另补了两个先失败后修复的边界回归：conditional/无结论 checkpoint 中的过期记录也必须撤销信任；同一位置多条 CodeQL 告警不能按列表顺序覆盖有效证据。另验证了空格路径、百分号编码和本地 file URI 的一致定位。

测试环境通过 `uv sync --frozen --extra web --extra dev --inexact` 补齐锁定的 Web/开发依赖；没有修改依赖声明或锁文件，没有调用外部 LLM。
