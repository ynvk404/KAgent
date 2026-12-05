from __future__ import annotations

import json
from copy import deepcopy
from typing import Any, Dict, List, Optional

from src.llm.core.client import Client, Pinger
from src.llm.core.tool_schema import normalize_tool_spec
from src.llm.runtime.metrics import anthropic_usage
from src.llm.transport.errors import classify_backend
from src.llm.providers import (
    ANTHROPIC_DEFAULT_MAX_TOKENS,
    ANTHROPIC_VERSION,
    anthropic_accepts_temperature,
)
from src.llm.transport.retry import RetryOptions, with_retry
from src.llm.transport.http import (
    aborted,
    attach_retry_after,
    new_provider_async_client,
    ping_models_endpoint,
    resolve_max_tokens,
    run_cancellable,
)
from src.llm.core.types import ChatRequest, ChatResponse, FunctionCall, Message, ToolCall, ToolSpec


# Tiếp nhận giao thức Messages của Anthropic và trả cấu trúc hội thoại chung cho Agent.
class AnthropicClient(Client, Pinger):
    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        gen_opts: Optional[Dict[str, Any]] = None,
    ):
        if gen_opts is None:
            gen_opts = {}
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.model_id = model
        self.temperature = gen_opts.get("temperature")
        self.max_tokens = resolve_max_tokens(gen_opts)

    def _gen_opts(self) -> Dict[str, Any]:
        return {
            "temperature": self.temperature,
            "maxTokens": self.max_tokens,
        }

    def name(self) -> str:
        return "anthropic"

    def model(self) -> str:
        return self.model_id

    async def ping(self, signal: Optional[Any] = None) -> None:
        await ping_models_endpoint(
            self.base_url,
            {
                "x-api-key": self.api_key,
                "anthropic-version": ANTHROPIC_VERSION,
            },
            "anthropic",
        )

    async def chat(self, request: ChatRequest, signal: Optional[Any] = None) -> ChatResponse:
        body = deepcopy(encode_request(request, request.model or self.model_id, self._gen_opts()))
        return await with_retry(
            lambda: self._chat_once(body, signal),
            RetryOptions(signal=signal),
        )

    # Gửi một yêu cầu Messages có thể hủy, kiểm tra lỗi rồi nhận văn bản và yêu cầu dùng công cụ.
    async def _chat_once(self, body: Dict[str, Any], signal: Optional[Any] = None) -> ChatResponse:
        # Dùng client Provider riêng và theo dõi tín hiệu hủy khi chờ mạng.
        async with new_provider_async_client() as client:
            try:
                resp = await run_cancellable(
                    client.post(
                        f"{self.base_url}/messages",
                        headers={
                            "Content-Type": "application/json",
                            "x-api-key": self.api_key,
                            "anthropic-version": ANTHROPIC_VERSION,
                        },
                        json=body
                    ),
                    signal,
                )
            except Exception as err:
                if aborted(signal):
                    raise
                raise classify_backend('anthropic', err, 0, None)

            # Kiểm tra mã HTTP và JSON trước khi diễn giải các khối nội dung.
            raw = resp.text
            if resp.status_code != 200:
                raise attach_retry_after(classify_backend('anthropic', None, resp.status_code, raw), resp)

            try:
                out = resp.json()
            except json.JSONDecodeError:
                raise classify_backend('anthropic', None, resp.status_code, f"invalid JSON from anthropic: {raw}")

            if out.get("error", {}).get("message"):
                raise classify_backend('anthropic', None, resp.status_code, out["error"]["message"])

            # Ghép khối văn bản, tách tool_use và quy trạng thái kết thúc về hợp đồng chung.
            blocks = out.get("content") or []
            text_parts = [
                b.get("text", "")
                for b in blocks
                if b.get("type") == "text"
            ]
            text = "".join(text_parts)

            calls = [b for b in blocks if b.get("type") == "tool_use"]

            msg = Message(role="assistant", content=text)
            if calls:
                msg.tool_calls = [block_to_tool_call(b) for b in calls]

            return ChatResponse(message=msg, finish_reason=map_finish_reason(out.get("stop_reason")),
                                usage=anthropic_usage(out.get("usage")))


def block_to_tool_call(block: Dict[str, Any]) -> ToolCall:
    return ToolCall(
        id=block.get("id") or "",
        function=FunctionCall(
            name=block.get("name") or "",
            arguments=json.dumps(block.get("input") or {}),
        ),
    )


def map_finish_reason(reason: Optional[str]) -> str:
    if reason in ("end_turn", "stop_sequence"):
        return "stop"
    if reason == "tool_use":
        return "tool_calls"
    if reason == "max_tokens":
        return "length"
    return reason or ""


# Mã hóa hội thoại sang Anthropic: System Prompt tách riêng khỏi danh sách thông điệp.
def encode_request(
    req: ChatRequest,
    model: str,
    gen_opts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if gen_opts is None:
        gen_opts = {}

    # Gom chỉ dẫn hệ thống và chuyển các thông điệp còn lại qua bộ mã hóa từng vai trò.
    system_text = "\n\n".join(
        m.content for m in req.messages if m.role == 'system'
    )

    messages: List[Dict[str, Any]] = []
    for m in req.messages:
        if m.role == 'system':
            continue
        encoded = encode_message(m)
        if encoded is not None:
            messages.append(encoded)

    # Áp ngân sách đầu ra, mô tả công cụ và tùy chọn sinh mà mô hình hỗ trợ.
    max_tokens = resolve_max_tokens(gen_opts)
    body: Dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens if max_tokens and max_tokens > 0 else ANTHROPIC_DEFAULT_MAX_TOKENS,
        "messages": messages,
    }

    if system_text:
        body["system"] = system_text

    if req.tools:
        body["tools"] = [encode_tool(t) for t in req.tools]

    temperature = gen_opts.get("temperature")
    if temperature is not None and anthropic_accepts_temperature(model):
        body["temperature"] = temperature

    return body


def encode_message(m: Message) -> Optional[Dict[str, Any]]:
    if m.role == 'tool':
        return {
            "role": "user",
            "content": [{
                "type": "tool_result",
                "tool_use_id": getattr(m, "tool_call_id", None) or "",
                "content": m.content,
            }]
        }

    if m.role == 'assistant':
        content: List[Dict[str, Any]] = []
        if m.content:
            content.append({"type": "text", "text": m.content})

        tool_calls = getattr(m, "tool_calls", None) or []
        for tc in tool_calls:
            try:
                input_ = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                input_ = {}

            content.append({
                "type": "tool_use",
                "id": tc.id,
                "name": tc.function.name,
                "input": input_,
            })

        return {"role": "assistant", "content": content} if content else None

    return {"role": "user", "content": [{"type": "text", "text": m.content}]}


def encode_tool(tool: ToolSpec) -> Dict[str, Any]:
    tool = normalize_tool_spec(tool)
    return {
        "name": tool.function.name,
        "description": tool.function.description,
        "input_schema": tool.function.parameters,
    }
