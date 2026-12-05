# Giới hạn đầu vào cứng tùy chọn, tách khỏi ngưỡng thu gọn chủ động.
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.llm.providers import DEEPSEEK_CONTEXT_LIMITS, DEEPSEEK_DEFAULT_BASE_URL, KIMI_CONTEXT_WINDOWS

if TYPE_CHECKING:
    from src.llm.core.client import Client


@dataclass(frozen=True)
class InputBudget:
    input_limit: int | None = None
    source: str = "unknown"
    reserved_output_tokens: int = 0
    safety_tokens: int = 0


def resolve_input_budget(client: Client) -> InputBudget:
    # Giới hạn đầu vào tường minh gắn với chính client; không suy từ tên hiển thị Custom Provider.
    explicit = getattr(client, "input_token_limit", None)
    if type(explicit) is int and explicit > 0:
        return InputBudget(explicit, "explicit-input")
    return resolve_model_input_budget(client.name(), client.model(), getattr(client, "max_tokens", None),
                                      base_url=getattr(client, "base_url", "") or "")


def resolve_model_input_budget(provider: str, model: str, maximum: int | None = None, *,
                               base_url: str | None = None) -> InputBudget:
    # Tính ngân sách với phần dự phòng chung; thiếu URL cấu hình dùng mặc định factory.
    # Client đang chạy không có URL không được nhận dung lượng DeepSeek chính thức chỉ từ nhãn mô hình.
    window = None
    source = "unknown"
    default_output = 2048  # Giữ phần dự phòng đã có của factory và client Kimi gọi trực tiếp.
    if provider == "kimi":
        window = KIMI_CONTEXT_WINDOWS.get(model)
        source = "kimi-context"
    elif provider == "deepseek" and (base_url is None or base_url.rstrip("/") in {
        DEEPSEEK_DEFAULT_BASE_URL, DEEPSEEK_DEFAULT_BASE_URL + "/v1",
    }):
        limits = DEEPSEEK_CONTEXT_LIMITS.get(model)
        if limits is not None:
            window, default_output = limits
            source = "deepseek-context"
    if window is None:
        return InputBudget()
    # DeepSeek bỏ max_tokens nếu chưa đặt; dự phòng trần đầu ra cho mọi chế độ suy nghĩ.
    # Cách tính này không thay đổi cách bộ tiếp nhận gửi yêu cầu.
    output = maximum if type(maximum) is int and maximum > 0 else default_output
    safety = max(128, (window + 19) // 20)  # Dự phòng 5% cho sai số ước lượng.
    return InputBudget(max(0, window - output - safety), source, output, safety)


class ContextCapacityError(RuntimeError):
    # Từ chối đầu vào ngay tại máy trước khi gọi Provider; không phải lỗi tạm thời để thử lại.

    def __init__(self, estimate: int, budget: InputBudget, fixed_floor: int):
        self.estimate = estimate
        self.budget = budget
        self.fixed_floor = fixed_floor
        super().__init__(
            f"context capacity: estimated request {estimate} tokens exceeds hard input "
            f"budget {budget.input_limit} ({budget.source}); nonreducible context "
            f"at least {fixed_floor} tokens. Reduce input/context or select a larger "
            "capacity; session state is preserved. Estimates are approximate."
        )
