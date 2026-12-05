from __future__ import annotations

import json
from typing import Any, Callable

import httpx

from src.logger.logger import get_logger

from src.llm.core.client import StreamingClient
from src.llm.transport.errors import classify_backend
from src.llm.providers import (
    DEEPSEEK_MODELS,
    OPENAI_RECOMMENDED_MODELS,
    kimi_locks_temperature,
    kimi_supports_thinking_toggle,
)
from src.llm.core.reasoning import ReasoningCapabilities, ReasoningLevel, resolve_level
from src.llm.runtime.metrics import TokenUsage, openai_chat_usage
from src.llm.transport.retry import RetryInfo, RetryOptions, with_retry
from src.llm.transport.http import (
    attach_retry_after,
    new_call_id,
    new_provider_async_client,
    ping_models_endpoint,
    resolve_max_tokens,
    run_cancellable,
)
from src.llm.core.types import ChatRequest, ChatResponse, FunctionCall, Message, ToolCall

logger = get_logger("llm.openai")

_GROQ_GPT_OSS_MODELS = frozenset({"openai/gpt-oss-20b", "openai/gpt-oss-120b"})
_KIMI_REASONING_MODELS = frozenset({"kimi-k2.6", "kimi-k2.7-code"})


def _emit_delta(on_delta: Callable[[str], None], text: str) -> None:
    # Lỗi cập nhật hiển thị không được làm ngắt phản hồi Provider.
    try:
        on_delta(text)
    except Exception:
        logger.debug("LLM stream delta callback failed", exc_info=True)


def _kimi_thinking_requested(req: ChatRequest) -> bool:
    if req.thinking_enabled is not None:
        return req.thinking_enabled
    return req.reasoning_level is not None and req.reasoning_level is not ReasoningLevel.OFF


def reasoning_replay_eligible(message: Message, req: ChatRequest, provider: str, model: str) -> bool:
    # Kiểm tra cùng điều kiện gửi lại suy luận mà bộ mã hóa yêu cầu và bộ ước lượng sử dụng.
    return (
        provider in {"deepseek", "kimi"}
        and message.role == "assistant"
        and message.reasoning_content is not None
        and message.provider_state_provider == provider
        and message.provider_state_model == model
        and (provider == "deepseek" or model == "kimi-k2.7-code"
             or (model == "kimi-k2.6" and _kimi_thinking_requested(req)))
    )


# Giao tiếp Chat Completions cho các Provider tương thích, giữ khác biệt giao thức theo backend thật.
class OpenAIClient(StreamingClient):
    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        model: str = "",
        provider_name: str = "openai-compat",
        extra_headers: dict[str, str] | None = None,
        gen_opts: dict[str, Any] | None = None,
        log_error: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model_id = model
        self.label = provider_name
        self.extra_headers = extra_headers or {}
        self.log_error = log_error

        gen_opts = gen_opts or {}
        self.temperature = gen_opts.get("temperature")
        self.max_tokens = resolve_max_tokens(gen_opts)
        self.input_token_limit = gen_opts.get("input_token_limit")

    def name(self) -> str:
        return self.label

    def model(self) -> str:
        return self.model_id

    def reasoning_capabilities(
        self, *, has_tools: bool = False
    ) -> ReasoningCapabilities | None:
        if self.label == "deepseek" and self.model_id in DEEPSEEK_MODELS:
            return ReasoningCapabilities(
                frozenset({ReasoningLevel.OFF, ReasoningLevel.LOW, ReasoningLevel.HIGH}),
                aliases={ReasoningLevel.MEDIUM: ReasoningLevel.HIGH},
            )
        if self.label == "openai" and self.model_id in OPENAI_RECOMMENDED_MODELS:
            if has_tools:
                # Giữ thiết lập gọi hàm hiện có qua Chat Completions.
                return ReasoningCapabilities(
                    frozenset({ReasoningLevel.OFF}),
                    fallbacks={
                        level: ReasoningLevel.OFF
                        for level in (ReasoningLevel.LOW, ReasoningLevel.MEDIUM, ReasoningLevel.HIGH)
                    },
                )
            return ReasoningCapabilities(frozenset(ReasoningLevel))
        if self.label == "groq" and self.model_id in _GROQ_GPT_OSS_MODELS:
            # Các mô hình Groq này nhận low/medium/high nhưng không nhận none.
            return ReasoningCapabilities(frozenset({
                ReasoningLevel.LOW, ReasoningLevel.MEDIUM, ReasoningLevel.HIGH,
            }))
        if self.label == "kimi" and self.model_id == "kimi-k2.6":
            # Công tắc gốc xác nhận khả năng OFF; bật gốc không có mức LOW.
            return ReasoningCapabilities(frozenset({ReasoningLevel.OFF}))
        return None

    def headers(self) -> dict[str, str]:
        headers = {**self.extra_headers, "Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def ping(self) -> None:
        await ping_models_endpoint(self.base_url, self.headers(), self.label)

    def _on_retry(self, info: RetryInfo) -> None:
        if not self.log_error:
            return
        err = info["err"]
        self.log_error(
            "llm: transient error, retrying",
            {
                "backend": self.label,
                "attempt": info["attempt"],
                "delay_ms": info["delay_ms"],
                "category": getattr(err, "category", None),
                "status": getattr(err, "status_code", None),
                "detail": getattr(err, "detail", None),
            },
        )

    # ===== GỬI YÊU CẦU VÀ ĐỌC PHẢN HỒI =====
    # Gửi yêu cầu hoàn chỉnh với cơ chế hủy/thử lại, rồi chuyển phản hồi về thông điệp chung.
    async def chat(
        self,
        request: ChatRequest,
        signal: Any = None,
    ) -> ChatResponse:
        # Mã hóa yêu cầu theo Provider và theo dõi các lần thử lại của lời gọi.
        body = self.encode_request(request, False)
        retry_count = 0
        retry_wait_ms = 0.0

        def on_retry(info: RetryInfo) -> None:
            nonlocal retry_count, retry_wait_ms
            retry_count += 1
            retry_wait_ms += info["delay_ms"]
            self._on_retry(info)

        async def do_request() -> dict[str, Any]:
            async with new_provider_async_client() as client:
                try:
                    resp = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers=self.headers(),
                        json=body,
                    )
                except (httpx.ConnectError, httpx.TimeoutException) as err:
                    raise classify_backend(self.label, err, 0, None) from err

                if resp.status_code >= 400:
                    raise attach_retry_after(
                        classify_backend(
                            self.label, None, resp.status_code, resp.text
                        ),
                        resp,
                    )

                try:
                    data = resp.json()
                except ValueError as err:
                    raise classify_backend(
                        self.label, None, resp.status_code, f"invalid JSON: {resp.text}"
                    ) from err

                return data

        async def attempt() -> dict[str, Any]:
            return await run_cancellable(do_request(), signal)

        # Thử lại qua chính sách chung; tín hiệu hủy vẫn ngắt được yêu cầu đang chờ.
        data = await with_retry(
            attempt,
            RetryOptions(signal=signal, on_retry=on_retry),
        )

        # Từ chối phản hồi báo lỗi hoặc thiếu lựa chọn trước khi đọc nội dung và lời gọi công cụ.
        if data.get("error"):
            raise RuntimeError(data["error"].get("message", "backend error"))

        choices = data.get("choices", [])
        if not choices:
            raise RuntimeError(f"{self.label}: empty choices")

        choice = choices[0]
        message = choice.get("message", {})

        # DeepSeek và Kimi cần trạng thái suy luận riêng để tiếp tục sau công cụ.
        # Giữ riêng với nội dung trả lời cuối được hiển thị.
        msg = Message(
            role="assistant",
            content=message.get("content") or "",
            reasoning_content=(
                message.get("reasoning_content")
                if self.label == "deepseek"
                or (self.label == "kimi" and self.model_id in _KIMI_REASONING_MODELS)
                else None
            ),
            provider_state_provider=self.label,
            provider_state_model=self.model_id,
        )

        # Chuyển lời gọi công cụ sang cấu trúc chung để Agent thực thi ở bước sau.
        if message.get("tool_calls"):
            msg.tool_calls = [
                ToolCall(
                    id=tc.get("id") or new_call_id(),
                    function=FunctionCall(
                        name=tc.get("function", {}).get("name", ""),
                        arguments=tc.get("function", {}).get("arguments", ""),
                    ),
                )
                for tc in message["tool_calls"]
            ]

        return ChatResponse(
            message=msg, finish_reason=choice.get("finish_reason", ""),
            usage=openai_chat_usage(data.get("usage")), retry_count=retry_count,
            retry_wait_ms=round(retry_wait_ms, 2),
        )

    # Nhận phản hồi theo luồng, ghép nội dung và lời gọi công cụ thành một kết quả LLM.
    async def chat_stream(
        self,
        request: ChatRequest,
        on_delta: Callable[[str], None],
        signal: Any = None,
    ) -> ChatResponse:
        body = self.encode_request(request, True)
        retry_count = 0
        retry_wait_ms = 0.0

        def on_retry(info: RetryInfo) -> None:
            nonlocal retry_count, retry_wait_ms
            retry_count += 1
            retry_wait_ms += info["delay_ms"]
            self._on_retry(info)

        async def open_stream() -> tuple[httpx.AsyncClient, httpx.Response]:
            client = new_provider_async_client()
            try:
                req_obj = client.build_request(
                    "POST",
                    f"{self.base_url}/chat/completions",
                    headers={**self.headers(), "Accept": "text/event-stream"},
                    json=body,
                )
                resp = await client.send(req_obj, stream=True)
            except (httpx.ConnectError, httpx.TimeoutException) as err:
                await client.aclose()
                raise classify_backend(self.label, err, 0, None) from err

            if resp.status_code >= 400:
                raw = await resp.aread()
                await resp.aclose()
                await client.aclose()
                raise attach_retry_after(
                    classify_backend(
                        self.label, None, resp.status_code, raw.decode("utf-8", "replace")
                    ),
                    resp,
                )

            return client, resp

        async def attempt() -> tuple[httpx.AsyncClient, httpx.Response]:
            return await run_cancellable(open_stream(), signal)

        # Mở luồng qua chính sách thử lại trước khi bắt đầu tích lũy phản hồi.
        client, resp = await with_retry(
            attempt,
            RetryOptions(signal=signal, on_retry=on_retry),
        )

        chunks: list[str] = []
        reasoning_chunks: list[str] = []
        finish = ""
        tool_parts: dict[int, dict[str, str]] = {}
        fallback_index = -1
        usage: TokenUsage | None = None

        # Đọc sự kiện luồng, giữ riêng nội dung hiển thị, suy luận và từng phần lời gọi công cụ.
        async def consume() -> None:
            nonlocal finish, fallback_index, usage

            async for line in resp.aiter_lines():
                if not line or not line.startswith("data:"):
                    continue

                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break

                try:
                    chunk = json.loads(data_str)
                except Exception:
                    continue

                parsed_usage = openai_chat_usage(chunk.get("usage"))
                if parsed_usage is not None:
                    usage = parsed_usage

                choices = chunk.get("choices", [])
                if not choices:
                    continue

                choice = choices[0]

                if choice.get("finish_reason"):
                    finish = choice["finish_reason"]

                delta = choice.get("delta", {})

                if delta.get("reasoning_content"):
                    reasoning = delta["reasoning_content"]
                    if self.label == "deepseek" or (
                        self.label == "kimi" and self.model_id in _KIMI_REASONING_MODELS
                    ):
                        reasoning_chunks.append(reasoning)
                    # Suy luận có cấu trúc không phải văn bản hội thoại và không đưa ra UI.
                    # Vẫn giữ để gửi lại Provider, kể cả khi phản hồi đến từ endpoint tương thích.

                if delta.get("content"):
                    text = delta["content"]
                    _emit_delta(on_delta, text)
                    chunks.append(text)

                for tc in delta.get("tool_calls", []):
                    idx = tc.get("index")

                    if idx is None:
                        if (
                            tc.get("id")
                            or tc.get("function", {}).get("name")
                            or fallback_index < 0
                        ):
                            fallback_index += 1
                        idx = fallback_index

                    current = tool_parts.setdefault(
                        idx, {"id": "", "name": "", "arguments": ""}
                    )

                    if tc.get("id"):
                        current["id"] = tc["id"]

                    fn = tc.get("function", {})
                    if fn.get("name"):
                        current["name"] += fn["name"]
                    if fn.get("arguments"):
                        current["arguments"] += fn["arguments"]

        # Theo dõi hủy khi đọc và luôn đóng kết nối trước khi tổng hợp thông điệp cuối.
        try:
            await run_cancellable(consume(), signal)
        finally:
            await resp.aclose()
            await client.aclose()

        msg = Message(
            role="assistant",
            content="".join(chunks),
            reasoning_content="".join(reasoning_chunks) or None,
            provider_state_provider=self.label,
            provider_state_model=self.model_id,
        )

        if tool_parts:
            msg.tool_calls = [
                ToolCall(
                    id=value["id"] or new_call_id(),
                    function=FunctionCall(
                        name=value["name"],
                        arguments=value["arguments"],
                    ),
                )
                for value in tool_parts.values()
            ]

        return ChatResponse(
            message=msg, finish_reason=finish, usage=usage,
            retry_count=retry_count,
            retry_wait_ms=round(retry_wait_ms, 2),
        )

    # ===== MÃ HÓA NGỮ CẢNH VÀ TÙY CHỌN PROVIDER =====
    # Chuyển yêu cầu chung sang giao thức của backend, giữ liên kết công cụ và tùy chọn suy luận phù hợp.
    def encode_request(self, req: ChatRequest, stream: bool) -> dict[str, Any]:
        messages: list[dict[str, Any]] = []

        # Chuyển lịch sử sang thông điệp giao thức, giữ mã nối kết quả với lời gọi công cụ.
        for m in req.messages:
            msg: dict[str, Any] = {"role": m.role, "content": m.content}

            if m.tool_call_id:
                msg["tool_call_id"] = m.tool_call_id

            if m.name:
                msg["name"] = m.name

            # Chỉ gửi lại trạng thái riêng cho cùng Provider và mô hình đã xác minh.
            # Endpoint tương thích khác có thể từ chối trường ngoài chuẩn này.
            if reasoning_replay_eligible(m, req, self.label, self.model_id):
                msg["reasoning_content"] = m.reasoning_content

            if m.tool_calls:
                msg["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in m.tool_calls
                ]

            messages.append(msg)

        # Ghép mô hình, thông điệp và mô tả công cụ vào phần thân yêu cầu.
        body: dict[str, Any] = {
            "model": self.model_id,
            "stream": stream,
            "messages": messages,
        }
        if stream and self.label == "openai":
            body["stream_options"] = {"include_usage": True}

        if req.tools:
            encoded_tools = []
            for tool in req.tools:
                if hasattr(tool, "function"):
                    encoded_tools.append(
                        {
                            "type": getattr(tool, "type", "function"),
                            "function": {
                                "name": tool.function.name,
                                "description": tool.function.description,
                                "parameters": tool.function.parameters,
                            },
                        }
                    )
                elif isinstance(tool, dict):
                    encoded_tools.append(tool)

            body["tools"] = encoded_tools

        # Quy mức suy luận chung theo khả năng mô hình trước khi thêm tùy chọn riêng từng Provider.
        resolution = (
            resolve_level(
                req.reasoning_level,
                self.reasoning_capabilities(has_tools=bool(req.tools)),
            )
            if req.reasoning_level is not None
            else None
        )
        effective = resolution.effective if resolution is not None else None

        if self.label == "openai" and self.model_id in OPENAI_RECOMMENDED_MODELS:
            # KAgent gọi hàm qua Chat Completions; các mô hình GPT-6 Luna/Sol này cần mức none trên endpoint đó.
            body["reasoning_effort"] = (
                "none" if effective is ReasoningLevel.OFF or effective is None
                else effective.value
            )

        if self.label == "groq" and self.model_id in _GROQ_GPT_OSS_MODELS:
            # Mặc định Groq có thể để lộ thẻ think; yêu cầu dạng ẩn.
            body["reasoning_format"] = "hidden"
            if effective is not None and effective is not ReasoningLevel.OFF:
                body["reasoning_effort"] = effective.value

        if self.label == "kimi" and self.model_id == "kimi-k2.6":
            body["thinking"] = {
                "type": "enabled" if _kimi_thinking_requested(req) else "disabled"
            }
        elif self.label == "kimi" and kimi_supports_thinking_toggle(self.model_id):
            body["thinking"] = {"type": "disabled"}
        elif self.label == "deepseek":
            # API mặc định bật; gửi lựa chọn của KAgent để /thinking điều khiển cả yêu cầu Provider.
            # Bên gọi ngoài Agent không cung cấp lựa chọn vẫn giữ mặc định API.
            if effective is not None:
                body["thinking"] = {
                    "type": "disabled" if effective is ReasoningLevel.OFF else "enabled"
                }
                if effective is not ReasoningLevel.OFF:
                    body["reasoning_effort"] = effective.value
            elif req.thinking_enabled is not None:
                body["thinking"] = {
                    "type": "enabled" if req.thinking_enabled else "disabled"
                }

        openai_reasoning = (
            self.label == "openai"
            and effective is not None
            and effective is not ReasoningLevel.OFF
        )
        deepseek_thinking = (
            self.label == "deepseek"
            and (
                (effective is not None and effective is not ReasoningLevel.OFF)
                or (effective is None and bool(req.thinking_enabled))
            )
        )
        # Chỉ gửi nhiệt độ và giới hạn đầu ra khi phù hợp chế độ suy luận và tên trường của backend.
        if self.temperature is not None and not (
            self.label == "kimi" and kimi_locks_temperature(self.model_id)
        ) and not openai_reasoning and not deepseek_thinking:
            body["temperature"] = self.temperature

        if self.max_tokens is not None and self.max_tokens > 0:
            if self.label in {"kimi", "openai"}:
                body["max_completion_tokens"] = self.max_tokens
            else:
                body["max_tokens"] = self.max_tokens

        return body
