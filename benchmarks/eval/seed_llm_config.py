#!/usr/bin/env python3
"""把 DSH（deepseek harness）的 LLM 后端配置为 DeepVuln 的 LLM 后端。

背景：DeepVuln 的 LLM 客户端只从数据库 `llm_configs` 表构建
（scan_tasks → LLMConfigService.get_agent_scan_config / adversarial_service
→ get_verification_config），没有环境变量兜底。本脚本按 preset 幂等 upsert
一行 `provider=custom, config_type=both`（agent 扫描与可利用性/对抗验证共用）
的配置，并在设为默认时把其他默认行降级（get_config_by_type 用
scalar_one_or_none，多行 default 会 MultipleResultsFound）。

可用 preset（--preset 选择，默认 opencode-go 与历史基线一致）：
  opencode-go          opencode.ai zen 网关 / omen-alpha（历史基线模型）
  bigmodel-glm53flash  智谱 bigmodel coding 端点 / glm-5.3-flash
                       （DSH provider `glm`，ctx 1M / max out 131072）

API key 来源（按优先级）：
  1. --api-key 显式传入
  2. 环境变量（preset 对应，如 GLM_API_KEY / OPENCODE_GO_API_KEY）
  3. DSH 凭据库 /root/.dsh/.credentials.yaml 的 refs.<同名键>

用法：
  # 标准场景：web 栈已起（postgres）。连 DEEPVULN_DB_URL 或默认 URL。
  python3 benchmarks/eval/seed_llm_config.py --preset bigmodel-glm53flash

  # 本地 sqlite 快速验证：
  DEEPVULN_DB_URL="sqlite+aiosqlite:///./data/deepvuln.db" \
      python3 benchmarks/eval/seed_llm_config.py --preset bigmodel-glm53flash

  # 只看将要写入什么，不改库：
  python3 benchmarks/eval/seed_llm_config.py --preset bigmodel-glm53flash --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

CREDENTIALS_FILE = Path("/root/.dsh/.credentials.yaml")

# preset 定义：base_url/model/显示名 + DSH settings.yaml.imported 里的模型元数据
# + api key 解析（env 变量名 / DSH credentials refs 键名）
PRESETS: dict[str, dict] = {
    "opencode-go": {
        "base_url": "https://opencode.ai/zen/go/v1",
        "model": "omen-alpha",
        "name": "opencode-go / omen-alpha (DSH)",
        "context_size": 1_000_000,
        "max_tokens": 131_072,
        "api_key_env": "OPENCODE_GO_API_KEY",
        "credentials_ref": "OPENCODE_GO_API_KEY",
    },
    "bigmodel-glm53flash": {
        # DSH provider `glm`：智谱 coding plan 端点，glm-5.3-flash
        # 元数据（DSH 实测维护）：ctx 1M / max out 131072 / text+image
        "base_url": "https://open.bigmodel.cn/api/coding/paas/v4",
        "model": "glm-5.3-flash",
        "name": "bigmodel / glm-5.3-flash (DSH glm provider)",
        "context_size": 1_000_000,
        "max_tokens": 131_072,
        "api_key_env": "GLM_API_KEY",
        "credentials_ref": "GLM_API_KEY",
    },
}
DEFAULT_PRESET = "opencode-go"


def resolve_api_key(preset: dict) -> str | None:
    key = os.environ.get(preset["api_key_env"])
    if key:
        return key
    if CREDENTIALS_FILE.exists():
        try:
            import yaml

            data = yaml.safe_load(CREDENTIALS_FILE.read_text()) or {}
            key = (data.get("refs") or {}).get(preset["credentials_ref"])
            return key or None
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] 读取 {CREDENTIALS_FILE} 失败: {exc}")
    return None


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--preset",
        choices=list(PRESETS),
        default=DEFAULT_PRESET,
        help="LLM 后端预设（默认 opencode-go，与历史基线一致）",
    )
    ap.add_argument(
        "--api-key", default=None, help="显式指定 API key（优先于 env / DSH credentials）"
    )
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    preset = PRESETS[args.preset]
    api_key = args.api_key or resolve_api_key(preset)
    if not api_key:
        print(f"[err] 未找到 {preset['api_key_env']}（env 与 ~/.dsh/.credentials.yaml 均无）")
        return 1

    from src.web.core.config import get_database_settings
    from src.web.models.database import get_session_local, init_db
    from src.web.models.llm_config import LLMConfig

    url = os.environ.get("DEEPVULN_DB_URL") or get_database_settings().url
    print(f"[db] {url.split('@')[-1] if '@' in url else url}")

    # init_db 会建引擎并 create_all（幂等）
    await init_db(url)
    session_local = get_session_local()
    from sqlalchemy import select

    async with session_local() as db:
        existing = (
            (
                await db.execute(
                    select(LLMConfig).where(
                        (LLMConfig.base_url == preset["base_url"])
                        & (LLMConfig.model == preset["model"])
                    )
                )
            )
            .scalars()
            .first()
        )
        values = {
            "name": preset["name"],
            "provider": "custom",
            "api_key": api_key,
            "base_url": preset["base_url"],
            "model": preset["model"],
            "context_size": preset["context_size"],
            "temperature": 0,
            "max_tokens": preset["max_tokens"],
            "timeout": 300,
            "max_retries": 3,
            "max_concurrent_requests": 10,
            "is_default": True,
            "config_type": "both",
        }
        if args.dry_run:
            print(
                f"[dry-run] 将 {'更新' if existing else '新增'} 配置: "
                f"{preset['name']} model={preset['model']} key={api_key[:6]}***"
            )
            return 0

        if existing:
            for k, v in values.items():
                setattr(existing, k, v)
            print(f"[ok] 已更新既有配置 id={existing.id}")
        else:
            db.add(LLMConfig(**values))
            print("[ok] 新增配置")
        # 该配置设为默认后，其余默认行降级（get_config_by_type 用
        # scalar_one_or_none，多行 default 会 MultipleResultsFound）
        others = (
            (
                await db.execute(
                    select(LLMConfig).where(LLMConfig.is_default == True)  # noqa: E712
                )
            )
            .scalars()
            .all()
        )
        demoted = 0
        for row in others:
            if row.base_url == preset["base_url"] and row.model == preset["model"]:
                continue
            row.is_default = False
            demoted += 1
        if demoted:
            print(f"[ok] 已将 {demoted} 条其他默认配置降级（避免 default 多行冲突）")
        await db.commit()

        # 验证两条消费链路都能取到该配置
        from src.web.services.llm_config_service import LLMConfigService

        for label, getter in (
            ("agent_scan", LLMConfigService.get_agent_scan_config),
            ("verification", LLMConfigService.get_verification_config),
        ):
            cfg = await getter(db)
            if cfg is None:
                print(f"[FAIL] {label}: 取不到配置")
                return 1
            print(f"[ok] {label} -> {cfg.name} ({cfg.provider}/{cfg.model})")
    print(f"[done] DeepVuln 将使用 {preset['name']} 作为 LLM 后端")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
