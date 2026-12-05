from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from src.llm.core.reasoning import ReasoningLevel
from src.llm.runtime.metrics import TokenUsage
from src.tools.common.runtime_metadata import RuntimeMetadata

Role = Literal[
    "system",
    "user",
    "assistant",
    "tool",
]

@dataclass(slots=True)
class FunctionCall:
    name: str
    arguments: str

# ===== THÔNG TIN PROVIDER =====

@dataclass(slots=True)
class GeminiProvider:
    thought_signature: str | None = None

@dataclass(slots=True)
class ToolProvider:
    gemini: GeminiProvider | None = None

# ===== YÊU CẦU GỌI CÔNG CỤ =====

@dataclass(slots=True)
class ToolCall:
    id: str
    function: FunctionCall
    type: Literal["function"] = "function"
    provider: ToolProvider | None = None

# ===== THÔNG ĐIỆP HỘI THOẠI =====

@dataclass(slots=True)
class Message:
    role: Role
    content: str
    # Trạng thái riêng của Provider tách khỏi câu trả lời hiển thị.
    # DeepSeek cần gửi lại phần này khi tiếp tục lượt gọi có công cụ.
    reasoning_content: str | None = None
    tool_calls: list[ToolCall] | None = None
    tool_call_id: str | None = None
    name: str | None = None
    # Kết quả công cụ nội bộ; Provider chỉ tuần tự hóa các trường giao thức đã định.
    tool_status: str | None = None
    tool_error_kind: str | None = None
    tool_http_status: int | None = None
    tool_truncated: bool = False
    tool_runtime: RuntimeMetadata | None = None
    # Tham chiếu giúp bộ điều khiển tiết kiệm token; không phải Evidence hoặc quyền đã duyệt.
    tool_result_refs: list[dict[str, Any]] | None = None
    tool_result_scope: dict[str, str] | None = None
    # Chỉ lưu nguồn gốc lần chèn Skill; không khôi phục quyền dùng Skill đang hoạt động.
    skill_activation: dict[str, str] | None = None
    # Ràng buộc còn hiệu lực sau thu gọn; trường này không cấp quyền truy cập.
    skill_admission_required: bool = False
    # Lưu nguồn nội dung HTTP do Agent tiếp nhận, không cấp quyền thực thi hoặc đọc Evidence.
    # Quá trình lưu phiên riêng tư giữ lại thông tin nguồn này.
    http_response_sources: list[str] | None = None
    # Dấu kiểm tra độ mới chỉ có trong Runtime, không lưu trong phiên.
    http_runtime_stamp: tuple | None = None
    # Nguồn gốc nội bộ ngăn trạng thái riêng của Provider truyền sang bộ tiếp nhận khác.
    provider_state_provider: str | None = None
    provider_state_model: str | None = None
    # Giữ thứ tự các phần Gemini; phần suy nghĩ có chữ ký chỉ phục vụ phát lại chính xác.
    # Không đưa chúng vào hiện vật hiển thị.
    gemini_parts: list[dict[str, Any]] | None = None

# ===== ĐỊNH NGHĨA CÔNG CỤ =====

@dataclass(slots=True)
class ToolFunction:
    name: str
    description: str
    parameters: dict[str, Any]

@dataclass(slots=True)
class ToolSpec:
    function: ToolFunction
    type: Literal["function"] = "function"

# ===== YÊU CẦU VÀ KẾT QUẢ LLM =====

@dataclass(slots=True)
class ChatRequest:
    model: str
    messages: list[Message]
    tools: list[ToolSpec] | None = None
    stream: bool | None = None
    # None giữ mặc định Provider; giá trị khác là lựa chọn suy nghĩ tường minh nếu Provider hỗ trợ.
    thinking_enabled: bool | None = None
    # Mức chung do bên gọi yêu cầu hoặc đã chọn cho cả lượt Agent.
    # Bộ tiếp nhận kiểm tra lại khả năng mô hình trước khi mã hóa.
    reasoning_level: ReasoningLevel | None = None
    requested_reasoning_level: ReasoningLevel | None = None

    def __post_init__(self) -> None:
        if self.reasoning_level is None or self.thinking_enabled is None:
            return
        if (self.reasoning_level is ReasoningLevel.OFF) != (not self.thinking_enabled):
            raise ValueError("reasoning_level conflicts with thinking_enabled")

FinishReason = Literal[
    "stop",
    "length",
    "tool_calls",
] | str

@dataclass(slots=True)
class ChatResponse:
    message: Message
    finish_reason: FinishReason
    usage: TokenUsage | None = None
    retry_count: int | None = None
    retry_wait_ms: float | None = None

# ===== ĐỌC THAM SỐ CÔNG CỤ =====

def parsed_args(call: FunctionCall) -> dict[str, Any]:
    if not call.arguments:
        return {}
    args = json.loads(call.arguments)
    if not isinstance(args, dict):
        raise ValueError("tool call arguments must be a JSON object")
    return args
