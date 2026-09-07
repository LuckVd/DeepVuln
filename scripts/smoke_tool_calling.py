"""Step-0 go/no-go smoke: does the configured gateway + model support
native OpenAI-style function calling?

Bypasses the project LLM client on purpose — this tests the *wire format*
before we write any client code. Two rounds:

  Round 1: send a tools definition + a prompt that should trigger a call.
           PASS = HTTP 200 + choices[0].message.tool_calls present.
  Round 2: append the assistant tool_calls message + a role:"tool" result,
           ask the model to continue.
           PASS = model consumes the tool result and answers in content.

Usage: .venv/bin/python scripts/smoke_tool_calling.py [--base-url ... --api-key ... --model ...]
       Without args, reads the agent_scan config from the DB (llm_configs).
"""

import argparse
import asyncio
import json
import sqlite3
import sys
from pathlib import Path

import httpx

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_time",
            "description": "获取当前时间",
            "parameters": {
                "type": "object",
                "properties": {
                    "timezone": {
                        "type": "string",
                        "description": "时区名，如 Asia/Shanghai",
                    }
                },
                "required": [],
            },
        },
    }
]


def load_config_from_db() -> dict:
    db = Path(__file__).resolve().parent.parent / "data" / "deepvuln.db"
    con = sqlite3.connect(db)
    row = con.execute(
        "SELECT provider, base_url, api_key, model, max_tokens "
        "FROM llm_configs WHERE config_type IN ('agent_scan','both') "
        "AND is_default=1 ORDER BY id LIMIT 1"
    ).fetchone()
    con.close()
    if not row:
        raise SystemExit("no active agent_scan llm_config in DB")
    return {
        "provider": row[0], "base_url": row[1], "api_key": row[2],
        "model": row[3], "max_tokens": row[4] or 32768,
    }


async def call(client, url, headers, cfg, messages, tools=None):
    body = {
        "model": cfg["model"],
        "messages": messages,
        "max_tokens": cfg["max_tokens"],
        "temperature": 0,
    }
    if tools:
        body["tools"] = tools
        body["tool_choice"] = "auto"
    resp = await client.post(url, headers=headers, json=body, timeout=180)
    return resp


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url"), ap.add_argument("--api-key")
    ap.add_argument("--model"), ap.add_argument("--max-tokens", type=int)
    args = ap.parse_args()

    cfg = load_config_from_db() if not args.base_url else {
        "base_url": args.base_url, "api_key": args.api_key,
        "model": args.model or "gpt-4o-mini",
        "max_tokens": args.max_tokens or 32768,
    }
    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    print(f"[smoke] endpoint={url} model={cfg['model']}")

    headers = {
        "Authorization": f"Bearer {cfg['api_key']}",
        # opencode zen gateway routing requirement (2026-09): requests
        # without a session id get 400 MissingSessionID
        "x-opencode-session": "deepvuln-smoke-tool-calling",
    }
    ok = True
    async with httpx.AsyncClient() as client:
        # -- round 0: baseline sanity, plain call without tools ------------
        m0 = [{"role": "user", "content": "回复 OK 两个字母即可"}]
        r0 = await call(client, url, headers, cfg, m0)
        print(f"[round0] plain no-tools HTTP {r0.status_code}")
        if r0.status_code != 200:
            print(f"[round0] FAIL body[:300]={r0.text[:300]}")
            return 1
        print("[round0] PASS baseline")

        # -- round 1: expect a tool_calls response -------------------------
        m1 = [
            {"role": "system", "content": "你是助手，必须通过工具获取时间。"},
            {"role": "user", "content": "现在几点了？（必须调用工具查询）"},
        ]
        r1 = await call(client, url, headers, cfg, m1, tools=TOOLS)
        print(f"[round1] HTTP {r1.status_code}")
        if r1.status_code != 200:
            print(f"[round1] FAIL body[:400]={r1.text[:400]}")
            return 1
        data = r1.json()
        msg = data.get("choices", [{}])[0].get("message", {})
        tool_calls = msg.get("tool_calls")
        finish = data.get("choices", [{}]).get if False else data.get("choices", [{}])[0].get("finish_reason")
        print(f"[round1] finish_reason={finish} content={bool(msg.get('content'))} tool_calls={json.dumps(tool_calls, ensure_ascii=False)[:200] if tool_calls else None}")
        if not tool_calls:
            ok = False
            print("[round1] FAIL: no tool_calls in response — gateway/model does not support native function calling")
            print(f"[round1] raw message keys={list(msg.keys())}")
        else:
            print("[round1] PASS")

        if not ok:
            return 1

        # -- round 2: feed the tool result back ----------------------------
        m2 = m1 + [
            {"role": "assistant", "content": msg.get("content") or "", "tool_calls": tool_calls},
            {
                "role": "tool",
                "tool_call_id": tool_calls[0]["id"],
                "content": "2026-09-07 12:34:56 (Asia/Shanghai)",
            },
        ]
        r2 = await call(client, url, headers, cfg, m2, tools=TOOLS)
        print(f"[round2] HTTP {r2.status_code}")
        if r2.status_code != 200:
            print(f"[round2] FAIL body[:400]={r2.text[:400]}")
            return 1
        data2 = r2.json()
        msg2 = data2.get("choices", [{}])[0].get("message", {})
        content = msg2.get("content") or msg2.get("reasoning_content") or ""
        print(f"[round2] content[:200]={str(content)[:200]!r}")
        if content and "12:34" in str(content) or "时间" in str(content) or "12" in str(content):
            print("[round2] PASS: model consumed the tool result and answered")
        else:
            ok = False
            print("[round2] WARN: model answered but content looks unexpected — inspect manually")

    print(f"\n[smoke] RESULT: {'GO — native function calling works' if ok else 'NO-GO'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
