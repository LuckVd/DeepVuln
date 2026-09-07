"""
OpenAI Client - LLM client for OpenAI and OpenAI-compatible APIs.

Supports:
- OpenAI API (GPT-4, GPT-3.5-turbo)
- Azure OpenAI
- Any OpenAI-compatible API (e.g., local models, other providers)
"""

import asyncio
import json
import os
import random
import time
from typing import Any

import httpx

from src.layers.l3_analysis.llm.client import (
    LLMClient,
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMError,
    LLMProvider,
    LLMRateLimitError,
    LLMResponse,
    LLMResponseError,
    LLMTimeoutError,
    LLMTruncatedResponseError,
    TokenUsage,
)

# Module-level callback: invoked on every 429 so that the adaptive
# concurrency manager can react immediately, even when the client
# is still retrying internally.
_on_rate_limit_callback = None


def set_rate_limit_callback(callback) -> None:
    """Register a callable to be invoked whenever a 429 is received.

    The callback receives no arguments and should be cheap (e.g.
    ``manager.report_rate_limit``).
    """
    global _on_rate_limit_callback
    _on_rate_limit_callback = callback


# ---------------------------------------------------------------------------
# LLM 调用追踪（可选）。设置环境变量 DEEPVULN_LLM_TRACE=<目录> 后，每次调用的
# 完整请求/响应/usage 以 JSONL 追加落盘（<dir>/llm_trace.jsonl），用于 benchmark
# 排查误报漏报与 token 审计。env 在每次调用时读取；任何 trace 失败不影响主流程。
# 注意不落 api_key。
# ---------------------------------------------------------------------------
def _llm_trace_dir() -> str:
    return (os.environ.get("DEEPVULN_LLM_TRACE") or "").strip()


def _write_llm_trace(record: dict[str, Any]) -> None:
    trace_dir = _llm_trace_dir()
    if not trace_dir:
        return
    try:
        from pathlib import Path

        d = Path(trace_dir)
        d.mkdir(parents=True, exist_ok=True)
        record.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        with (d / "llm_trace.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass  # trace 永不打断主流程


class OpenAIClient(LLMClient):
    """
    OpenAI API client.

    Can be configured for:
    - Standard OpenAI API
    - Azure OpenAI
    - Any OpenAI-compatible endpoint
    """

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
        organization: str | None = None,
        max_tokens: int = 16384,
        temperature: float = 0.1,
        timeout: int = 120,
        max_retries: int = 5,
        is_azure: bool = False,
        azure_deployment: str | None = None,
        azure_api_version: str = "2024-02-15-preview",
        json_mode: bool = False,
    ):
        """
        Initialize the OpenAI client.

        Args:
            model: Model identifier (e.g., "gpt-4", "gpt-3.5-turbo", "glm-4.7").
                   If None, uses "gpt-4" as default (P18: config file removed).
            api_key: OpenAI API key. If not provided, uses OPENAI_API_KEY env var.
            base_url: API base URL. If not provided, uses default OpenAI URL.
            organization: OpenAI organization ID.
            max_tokens: Maximum tokens in response.
            temperature: Sampling temperature (0.0-2.0).
            timeout: Request timeout in seconds.
            max_retries: Maximum retry attempts.
            is_azure: Whether to use Azure OpenAI format.
            azure_deployment: Azure deployment name (required for Azure).
            azure_api_version: Azure API version.
            json_mode: If True, requests JSON-only output via response_format.
        """
        # P18: Config file reading removed, use provided model or default
        if model is None:
            model = "gpt-4"  # Default model

        super().__init__(
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            timeout=timeout,
            max_retries=max_retries,
        )

        self.json_mode = json_mode
        self.is_azure = is_azure
        self.azure_deployment = azure_deployment
        self.azure_api_version = azure_api_version

        # Get API key from parameter or environment
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key and not is_azure:
            # For Azure, API key might be named differently
            self.api_key = os.getenv("AZURE_OPENAI_API_KEY")

        # Set base URL
        if base_url:
            self.base_url = base_url.rstrip("/")
        elif is_azure:
            azure_endpoint = os.getenv("AZURE_OPENAI_ENDPOINT")
            if azure_endpoint:
                self.base_url = azure_endpoint.rstrip("/")
            else:
                self.base_url = ""
        else:
            self.base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")

        self.organization = organization or os.getenv("OPENAI_ORG_ID")

        # HTTP client (lazy initialization)
        self._client: httpx.AsyncClient | None = None

    @property
    def provider(self) -> LLMProvider:
        """Get the provider type."""
        if self.is_azure:
            return LLMProvider.AZURE
        return LLMProvider.OPENAI

    @property
    def is_available(self) -> bool:
        """Check if the client is properly configured."""
        return bool(self.api_key)

    def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None or self._client.is_closed:
            headers = {
                "Content-Type": "application/json",
            }

            if self.is_azure:
                headers["api-key"] = self.api_key or ""
            else:
                headers["Authorization"] = f"Bearer {self.api_key}"

            if self.organization:
                headers["OpenAI-Organization"] = self.organization

            # opencode zen gateway routing requirement (2026-09): requests
            # without a session id are rejected with 400 MissingSessionID.
            # Other OpenAI-compatible providers ignore unknown headers.
            headers["x-opencode-session"] = f"deepvuln-{self.model}"

            self._client = httpx.AsyncClient(
                headers=headers,
                timeout=self.timeout,
            )

        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def _get_chat_url(self) -> str:
        """Get the chat completions URL."""
        if self.is_azure:
            return (
                f"{self.base_url}/openai/deployments/{self.azure_deployment}"
                f"/chat/completions?api-version={self.azure_api_version}"
            )
        return f"{self.base_url}/chat/completions"

    async def complete(
        self,
        prompt: str,
        **options,
    ) -> LLMResponse:
        """
        Generate a completion for the given prompt.

        Args:
            prompt: The input prompt.
            **options: Additional options (e.g., stop sequences).

        Returns:
            LLMResponse containing the generated text.
        """
        messages = [{"role": "user", "content": prompt}]
        return await self.complete_with_messages(messages, **options)

    async def complete_with_messages(
        self,
        messages: list[dict[str, str]],
        **options,
    ) -> LLMResponse:
        """
        Generate a completion using chat message format.

        Args:
            messages: List of message dicts with 'role' and 'content'.
            **options: Additional options.

        Returns:
            LLMResponse containing the generated text.

        Raises:
            LLMConfigurationError: If API key is not configured.
            LLMError: If the request fails.
        """
        if not self.is_available:
            raise LLMConfigurationError(
                "OpenAI API key not configured. Set OPENAI_API_KEY environment variable "
                "or pass api_key parameter."
            )

        client = self._get_client()

        # Build request body
        body: dict[str, Any] = {
            "messages": messages,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }

        # Set model (Azure uses deployment name)
        if not self.is_azure:
            body["model"] = self.model

        # Native function calling: tools/tool_choice passthrough. json_mode
        # is skipped when tools are present — most providers reject the
        # combination (forced JSON and tool choice are mutually exclusive).
        tools = options.get("tools")
        if tools:
            body["tools"] = tools
            body["tool_choice"] = options.get("tool_choice", "auto")
        elif self.json_mode:
            body["response_format"] = {"type": "json_object"}

        # Add optional parameters
        if "stop" in options:
            body["stop"] = options["stop"]
        if "top_p" in options:
            body["top_p"] = options["top_p"]
        if "presence_penalty" in options:
            body["presence_penalty"] = options["presence_penalty"]
        if "frequency_penalty" in options:
            body["frequency_penalty"] = options["frequency_penalty"]

        # Build context for error reporting
        error_context = {
            "model": self.model,
            "base_url": self.base_url,
            "max_tokens": self.max_tokens,
            "message_count": len(messages),
        }

        # Execute request with retries
        last_error: Exception | None = None

        # Get timeout from options or use default
        request_timeout = options.get("timeout", self.timeout)

        for attempt in range(self.max_retries):
            try:
                start_time = time.time()

                # Create timeout object for httpx
                import httpx as httpx_module
                http_timeout = httpx_module.Timeout(request_timeout, connect=60.0)

                response = await client.post(
                    self._get_chat_url(),
                    json=body,
                    timeout=http_timeout,
                )

                latency = time.time() - start_time

                # Handle rate limiting
                if response.status_code == 429:
                    retry_after = response.headers.get("retry-after")
                    retry_seconds = int(retry_after) if retry_after else 60
                    # Exponential backoff with jitter to avoid thundering herd
                    backoff = min(retry_seconds * (2 ** attempt), 120)
                    jitter = random.uniform(0.5, 1.5)

                    # Notify adaptive concurrency manager immediately
                    if _on_rate_limit_callback is not None:
                        try:
                            _on_rate_limit_callback()
                        except Exception:
                            pass  # never let the callback break the request flow

                    if attempt < self.max_retries - 1:
                        await asyncio.sleep(backoff * jitter)
                        continue

                    _write_llm_trace({
                        "event": "rate_limited",
                        "model": self.model,
                        "attempt": attempt,
                    })
                    raise LLMRateLimitError(
                        "Rate limit exceeded",
                        retry_after=retry_seconds,
                        context=error_context,
                    )

                # Handle other errors
                if response.status_code != 200:
                    error_body = response.text[:1000]  # Truncate error body
                    # 5xx server errors and 408 timeout are transient: retry with
                    # backoff instead of raising immediately (the is_retryable flag
                    # was previously set but never actually consumed for retries).
                    is_retryable = response.status_code >= 500 or response.status_code == 408
                    if is_retryable and attempt < self.max_retries - 1:
                        backoff = min(2 ** attempt, 60)
                        await asyncio.sleep(backoff)
                        last_error = LLMError(
                            f"OpenAI API error (status {response.status_code}): {error_body}",
                            is_retryable=True,
                            context={**error_context, "status_code": response.status_code},
                            suggestion="Check API status or try again later.",
                        )
                        continue
                    _write_llm_trace({
                        "event": "http_error",
                        "model": self.model,
                        "base_url": self.base_url,
                        "attempt": attempt,
                        "status_code": response.status_code,
                        "body": error_body[:2000],
                    })
                    raise LLMError(
                        f"OpenAI API error (status {response.status_code}): {error_body}",
                        is_retryable=is_retryable,
                        context={**error_context, "status_code": response.status_code},
                        suggestion="Check API status or try again later." if is_retryable else "Check your request parameters.",
                    )

                # Parse response
                data = response.json()

                # LLM trace（可选，DEEPVULN_LLM_TRACE）
                _choice = (data.get("choices") or [{}])[0]
                _msg = _choice.get("message") or {}
                _write_llm_trace({
                    "event": "chat",
                    "model": self.model,
                    "base_url": self.base_url,
                    "attempt": attempt,
                    "duration_ms": round(latency * 1000),
                    "request": {
                        "messages": body.get("messages"),
                        "max_tokens": body.get("max_tokens", self.max_tokens),
                        "temperature": body.get("temperature", self.temperature),
                        "json_mode": self.json_mode,
                    },
                    "response": {
                        "content": _msg.get("content", ""),
                        "reasoning_content": _msg.get("reasoning_content", ""),
                        "finish_reason": _choice.get("finish_reason"),
                        "usage": data.get("usage", {}),
                    },
                })

                return self._parse_response(data, latency)

            except httpx.TimeoutException as e:
                last_error = LLMTimeoutError(
                    f"Request timed out after {self.timeout}s: {e}",
                    timeout=self.timeout,
                    context=error_context,
                )
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(2 ** attempt)  # Exponential backoff
                    continue

            except httpx.RequestError as e:
                last_error = LLMError(
                    f"Request failed: {e}",
                    is_retryable=True,  # Network errors are usually retryable
                    context={**error_context, "error_type": type(e).__name__},
                    suggestion="Check network connectivity and API endpoint.",
                )
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(2 ** attempt)
                    continue

            except LLMRateLimitError:
                raise

            except LLMEmptyResponseError:
                raise  # Propagate empty response errors

            except LLMTruncatedResponseError:
                raise  # Propagate truncation errors

            except LLMError:
                raise

            except Exception as e:
                last_error = LLMError(
                    f"Unexpected error: {e}",
                    is_retryable=False,
                    context={**error_context, "error_type": type(e).__name__},
                )
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(2 ** attempt)
                    continue

        raise last_error or LLMError("Max retries exceeded", context=error_context)

    def _parse_response(
        self,
        data: dict[str, Any],
        latency: float,
    ) -> LLMResponse:
        """Parse OpenAI API response.

        Raises:
            LLMResponseError: If response parsing fails.
            LLMEmptyResponseError: If LLM returns empty content.
            LLMTruncatedResponseError: If response was truncated due to token limit.
        """
        try:
            choices = data.get("choices", [])
            if not choices:
                raise LLMResponseError(
                    "No choices in response",
                    raw_response=str(data),
                    context={"model": self.model},
                )

            choice = choices[0]
            message = choice.get("message", {})
            # GLM-5 and similar models may have both content and reasoning_content
            # content: final answer (what we want)
            # reasoning_content: thinking/reasoning process
            # Priority: use content if available and non-empty, otherwise fall back to reasoning_content
            content = message.get("content", "")
            if not content or not content.strip():
                # Fall back to reasoning_content if content is empty
                content = message.get("reasoning_content", "")
            finish_reason = choice.get("finish_reason")

            # Native function calling: agent-step responses carry the action
            # in tool_calls with empty content — that is a normal outcome,
            # not an empty-response error.
            tool_calls = message.get("tool_calls") or None
            if tool_calls:
                tool_calls = [
                    tc for tc in tool_calls
                    if isinstance(tc, dict) and tc.get("function", {}).get("name")
                ] or None

            # Extract usage
            usage_data = data.get("usage", {})

            # Handle Zhipu GLM API format which uses different field names
            # Zhipu GLM: {prompt_tokens, completion_tokens, total_tokens}
            # But sometimes returns as ints at top level or different nesting
            prompt_tokens = usage_data.get("prompt_tokens", 0)
            completion_tokens = usage_data.get("completion_tokens", 0)
            total_tokens = usage_data.get("total_tokens", 0)

            # Some Zhipu GLM responses may have different format
            if prompt_tokens == 0 and completion_tokens == 0 and total_tokens == 0:
                # Try alternative formats
                prompt_tokens = usage_data.get("prompt_tokens", 0) or usage_data.get("prompt", 0)
                completion_tokens = usage_data.get("completion_tokens", 0) or usage_data.get("completion", 0)
                total_tokens = usage_data.get("total_tokens", 0) or usage_data.get("total", 0)

            usage = TokenUsage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
            )

            # Check for empty response (but not truncated - truncated may have valid content).
            # A tool-call step legitimately has no content.
            if (
                (not content or not content.strip())
                and not tool_calls
                and finish_reason != "length"
            ):
                raise LLMEmptyResponseError(
                    prompt_preview=None,  # Prompt not available here
                    context={
                        "model": self.model,
                        "finish_reason": finish_reason,
                        "usage": usage_data,
                    },
                )

            # finish_reason="length" means response was truncated due to max_tokens.
            # Truncated JSON is almost always invalid — raise a retriable error so
            # the caller (e.g. adversarial verifier) can retry with a fresh request
            # rather than passing garbage into the JSON parser.
            if finish_reason == "length" and content:
                raise LLMTruncatedResponseError(
                    message=(
                        f"Response truncated at {usage.completion_tokens}/{self.max_tokens} tokens "
                        f"(model={self.model}). Consider increasing max_tokens."
                    ),
                    finish_reason=finish_reason,
                    token_usage={
                        "prompt_tokens": usage.prompt_tokens,
                        "completion_tokens": usage.completion_tokens,
                        "total_tokens": usage.total_tokens,
                    },
                    context={
                        "model": self.model,
                        "max_tokens": self.max_tokens,
                    },
                )

            # Update cumulative usage
            self._update_usage(usage)

            # Get model name
            model = data.get("model", self.model)

            return LLMResponse(
                content=content,
                model=model,
                provider=self.provider,
                usage=usage,
                finish_reason=finish_reason,
                raw_response=data,
                latency_seconds=latency,
                tool_calls=tool_calls,
            )

        except (KeyError, IndexError, TypeError) as e:
            raise LLMResponseError(
                f"Failed to parse response: {e}",
                raw_response=str(data),
                context={"model": self.model},
            )

    async def __aenter__(self) -> "OpenAIClient":
        """Async context manager entry."""
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        await self.close()
