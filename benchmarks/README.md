# DeepVuln 检测基准（Benchmark）

> 目标：给 py/go/java 三语言的检测链路出 **P/R 数字**（对应 Phase 18 关闭后的"下一步建议①"）。
> 原则：**小、可复现、真值机器可读**。第三方源不进 git（`fetch.sh` 一键恢复），自建的 mini 集与清单进 git。

## 目录结构

```
benchmarks/
├── README.md                      # 本文件
├── fetch.sh                       # 下载/恢复 third_party 全部源
├── mini/                          # ⭐ MINI 集：每语言 3 例，vuln/safe 成对（进 git）
│   ├── python/{sqli,cmdi,eval}/   #   Flask 入口 → sink / safe 对照
│   ├── go/{cmdi,sqli,ssrf}/       #   net/http handler → sink（vuln/ 子目录 + safe/ 子目录）
│   ├── java/{cmdi,sqli,crypto}/   #   Servlet doGet/doPost → sink
│   └── truth.json                 # 真值：CWE + sink 注释标记 + cwe_keywords 匹配词
├── owasp_subset_manifest.json     # OWASP BenchmarkJava 分层子集 150 例真值（进 git）
├── reposvul_subset_manifest.json  # ⭐ ReposVul 真实 CVE 分层子集 50 例真值（进 git）
├── eval/
│   ├── make_owasp_subset.py       # 从 expectedresults-1.2.csv 确定性抽样子集
│   ├── make_reposvul_subset.py    # 从 ReposVul NDJSON 分层抽样子集（语言×CWE，函数级金标准）
│   └── run_benchmark.py           # 评测入口（selfcheck / api 两模式）
├── results/                       # 评测报告输出（gitignore；reposvul_stage/ 暂存目录也在此）
└── third_party/                   # 第三方基准源（gitignore，fetch.sh 可重建）
    ├── securityeval/              #   Python 片段级：130 样本 / 75 CWE（vulnerable+patched）
    ├── go-test-bench/             #   Go 项目级漏洞应用（Contrast 官方，MIT）
    ├── django-nv/                 #   Python 项目级 Django 应用（NetSPI 维护）
    ├── owasp-benchmark/           #   Java 金标准 testcode 2740 用例 + 真值 CSV
    ├── findsecbugs/               #   Java 用例级标注样例（find-sec-bugs src/test 树）
    └── reposvul/                  #   仓库级真实 CVE（ICSE'24，Google Drive NDJSON 分卷，约 620MB）
```

## MINI 集（快速冒烟 + P/R）

每语言 3 例，模式取自三大基准的同型 taint 流：

| 语言 | case | CWE | vuln 链路 | safe 对照 |
|---|---|---|---|---|
| python | sqli | CWE-89 | 路由参数 → `%` 拼 SQL → `cursor.execute` | 参数化 `?` |
| python | cmdi | CWE-78 | 路由参数 → `os.system` 拼接 | argv 列表 `shell=False` |
| python | eval | CWE-95 | 路由参数 → `eval()` | `ast.literal_eval` |
| go | cmdi | CWE-78 | query 参数 → `exec.Command("sh","-c",…)` | argv 直传 + 白名单正则 |
| go | sqli | CWE-89 | query 参数 → Sprintf 拼 SQL → `QueryRow` | 占位符参数化 |
| go | ssrf | CWE-918 | query URL → `http.Get` | 前缀白名单校验 |
| java | cmdi | CWE-78 | doGet 参数 → `Runtime.exec` 拼接 | ProcessBuilder + 正则白名单 |
| java | sqli | CWE-89 | doGet 参数 → Statement 拼接 execute | PreparedStatement |
| java | crypto | CWE-327 | `MessageDigest.getInstance("MD5")` | SHA-256 |

约定：vuln 文件恰有一行含 `SINK:` 注释；safe 文件不含任何 `SINK:` 注释。`truth.json` 的
`sink_comment` 与 `cwe_keywords` 分别用于离线自检和 finding 类型匹配。

## OWASP BenchmarkJava 子集

从 `expectedresults-1.2.csv`（2740 例）按类别分层抽取 **150 例（75 正 / 75 负，覆盖全部 11 类）**，
seed=42 可复现。评测时脚本把选中的 `.java` 暂存到 `results/owasp_stage/` 再整体扫描，
避免未选中用例产生噪声。定位：**SAST 引擎对照基准**（合成 Servlet，CodeQL/Semgrep 的传统考卷）。

## ReposVul 子集（⭐ 泛化主基准）

**仓库级真实 CVE**（[ReposVul](https://github.com/Eshe0922/ReposVul)，ICSE'24）：数据集自带
漏洞版源文件全文（`code_before`）、修复版（`code`）与**函数级漏洞标注**（`function_before`）。
从 java/python 两卷 735 个合格 CVE 中**按池内占比**抽样 50 例（seed=42，默认
`--sampling proportional`，31 Python + 19 Java，44 例可配对修复版），金标准 = 带函数
标注的非测试源文件。比例抽样使样本族构成≈池构成（taint 可检族 ~40%），基准数字
可外推全池；旧多样性分层口径（每层保底 1 例，会把长尾授权类抬到 40%）保留为
`--sampling stratified`，仅用于历史基线复现。

- 抽样口径（详见 `make_reposvul_subset.py` docstring）：剔除 noinfo CWE、
  仅测试文件标注的 CVE（55 例）；同 CVE 多补丁取标注最强记录
- **pairwise 配对评测**（PrimeVul 式）：pre-patch 扫描测检出 → post-patch
  （修复版覆写漏洞文件）扫描测 safe 侧 FP → 通过 = 检出且修复后不再报同族
- 已知边界：暂存目录只含补丁触及的文件（非完整仓库快照），跨文件上下文
  弱于真实仓库；首轮回填建议 `--reposvul-limit 20` 控制 token

## 用法

```bash
# 0) 拉取第三方源（约 27MB + ReposVul 两卷约 620MB，可重复执行断点续拉；
#    ReposVul 走 Google Drive，本机需有 gdown，否则脚本会打印手动下载链接）
bash benchmarks/fetch.sh

# 0.5) 生成 ReposVul 子集清单（首次或调整 --total/--languages/--sampling 后）
python3 benchmarks/eval/make_reposvul_subset.py --total 50                # 按池占比（默认）
python3 benchmarks/eval/make_reposvul_subset.py --sampling stratified ... # 旧多样性分层

# 1) 离线自检（不需要 Web 服务）：真值标注 ↔ 文件一致性
python3 benchmarks/eval/run_benchmark.py --target mini --mode selfcheck
python3 benchmarks/eval/run_benchmark.py --target owasp-subset --mode selfcheck
python3 benchmarks/eval/run_benchmark.py --target reposvul --mode selfcheck

# 2) 走 Web API 实测 P/R（需先起 docker-compose-web 或本地 web 服务）
export DEEPVULN_URL=http://127.0.0.1:8000
export DEEPVULN_USER=admin DEEPVULN_PASS=...        # 或 DEEPVULN_API_KEY=...
python3 benchmarks/eval/run_benchmark.py --target mini --engines semgrep,ast,codeql
python3 benchmarks/eval/run_benchmark.py --target owasp-subset --engines semgrep,ast,codeql
python3 benchmarks/eval/run_benchmark.py --target reposvul --reposvul-limit 20   # 首轮小规模
python3 benchmarks/eval/run_benchmark.py --target reposvul --reposvul-skip-post  # 只测检出（省一半 token）

# 3) 探索性目标（只报 finding 计数分布，无自动真值）
python3 benchmarks/eval/run_benchmark.py --target securityeval
python3 benchmarks/eval/run_benchmark.py --target gotestbench
python3 benchmarks/eval/run_benchmark.py --target djangonv
```

报告落在 `benchmarks/results/<tag>_<target>/report.json`（含逐 case 明细便于排查漏报误报）。

## 指标口径

- **mini**：TP = vuln 文件上的 finding 且类型关键词命中该 case 的 `cwe_keywords`；
  FP = safe 文件上任何 finding，或 vuln 文件上类型不符的 finding；FN = 无 TP 的 case。
  输出 overall P/R/F1 + 分语言 recall。
- **owasp-subset**：按用例文件归属。正样本有 ≥1 finding 记 TP（否则 FN）；负样本有 finding 记 FP（否则 TN）。
- **reposvul**：案例级 Recall（检出该 CVE 的任何漏洞文件）；finding 级 Precision
  （跨族 FP + 上下文 FP 两种口径）；**pairwise accuracy** = 检出且修复后不再报同族
  （仅对可配对案例）；附函数级行命中（TP 是否落在标注函数行区间内）、分语言/漏报 CWE 分布。
  类型匹配用 CWE→漏洞族 token（刻意排除 "injection"/"rce" 泛化词）；
  无映射 CWE 退化为仅文件匹配（`type_open`，report 中有标记）。
- **探索性目标**：无自动真值，只输出引擎/vuln_type 分布，供人工分析。

## 可观测性（跑分时看什么）

| 数据 | 位置 | 说明 |
|---|---|---|
| Token 消耗 | `GET /api/v1/scans/{id}/token-usage` | 总量 + prompt/completion 分项 + 预算百分比（聚合自 scan 记录） |
| Agent 会话 | `GET /api/v1/scans/{id}/agent-conversation` | agent 引擎的完整多轮对话存档 |
| 对抗辩论 | `GET /api/v1/scans/{id}/adversarial-debate` | attacker/defender/arbiter 各轮记录（开启 adversarial 时） |
| 验证结论流 | `GET /api/v1/scans/{id}/events` | 含逐 finding 的 verification_result 事件 |
| **LLM 原始报文** | `$DEEPVULN_LLM_TRACE/llm_trace.jsonl` | 每次调用的完整 messages + 响应全文 + usage + 耗时（opt-in，见下） |
| 运行日志 | stderr（Rich）；可设 `DEEPVULN_LOGGING_FILE` 落盘 | `DEEPVULN_LOGGING_LEVEL=DEBUG` 提级 |

**开启 LLM 报文追踪**：在 web/celery 进程环境设 `DEEPVULN_LLM_TRACE=<目录>`
（如 compose 的 environment 或 `.env`），例如 `DEEPVULN_LLM_TRACE=./data/llm_trace`。
该 env 在每次调用时读取，不设即关闭；不落 api_key。

## 注意事项

1. 片段级源（SecurityEval/findsecbugs）主要衡量**引擎检出率**；项目级源（mini/django.nV/go-test-bench/Benchmark）
   才会走完 入口识别 → CPG 可达性 → 多轮裁决 全链路。
2. 默认引擎集由服务端 `DEFAULT_SCAN_ENGINES` 决定；LLM 相关环节（agent/llm_verify/adversarial）
   会显著影响耗时与结果，对比测试时请固定 `--engines` 与 `--config-json`。
3. 本机无 CodeQL 时相关维度走降级路径，P/R 数字反映的是降级形态。
