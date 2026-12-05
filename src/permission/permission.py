from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Literal, Protocol, runtime_checkable, TYPE_CHECKING

if TYPE_CHECKING:
    from src.permission.network.grants import HTTPPermissions
    from src.permission.runtime.execution import ExecutionPolicy

RiskTier = Literal["routine", "bounded-impact", "high-impact"]
_RISK_TIERS = frozenset({"routine", "bounded-impact", "high-impact"})


class UserControlledRefusal(PermissionError):
    # Người vận hành đã từ chối tường minh yêu cầu quyền.
    explicit_denial = True


class PermissionReviewStale(UserControlledRefusal):
    # Lượt rà soát hết hạn hoặc đổi chủ sở hữu/chính sách; chưa phải người vận hành từ chối.
    explicit_denial = False
    error_kind = 'permission_stale'


class PermissionPolicyBlocked(UserControlledRefusal):
    # Chính sách Runtime chặn thực thi, không phải quyết định từ chối của người vận hành.
    explicit_denial = False
    error_kind = 'policy_block'


class OperatorInputUnavailable(PermissionPolicyBlocked):
    # Không có khả năng tương tác; không được coi là câu trả lời hoặc từ chối.
    error_kind = 'input_unavailable'


class PermissionReviewCancelled(asyncio.CancelledError):
    """Escape cancels one proposal; whole-turn/task cancellation is separate."""

class Decision(str, Enum):
    ALLOW_ONCE = "allow-once"
    ALLOW_SESSION = "allow-session"
    DENY = "deny"
    GRANT_LAB = "grant-lab"

@dataclass(slots=True)
class PermissionRequest:
    tool: str
    summary: str
    detail: str
    no_session_cache: bool = field(default=False, kw_only=True)
    cache_key: str | None = field(default=None, kw_only=True)
    # Mô tả phạm vi cache chỉ để hiển thị; kiểm soát vẫn dựa vào cache_key.
    session_scope_display: str | None = field(default=None, kw_only=True)
    risk_tier: RiskTier = field(default="routine", kw_only=True)
    # Chỉ bật khi công cụ đã kiểm tra thao tác thông thường và đúng phạm vi.
    # Điều kiện này độc lập mức rủi ro và chính sách cache của phiên.
    yolo_auto_approve: bool = field(default=False, kw_only=True)
    # Công cụ tin cậy có thể buộc người vận hành rà soát kể cả khi bật YOLO.
    force_operator: bool = field(default=False, kw_only=True)
    offer_http_lab: bool = field(default=False, kw_only=True)
    # Callback kiểm tra vòng đời là metadata quyền, không phải nội dung hiển thị để duyệt.
    is_current: Callable[[], bool] | None = field(default=None, kw_only=True, repr=False, compare=False)

    @property
    def supports_session(self) -> bool:
        return bool(self.offer_http_lab or
                    (not self.no_session_cache and self.cache_key and self.session_scope_display))

    def __post_init__(self) -> None:
        if self.risk_tier not in _RISK_TIERS:
            raise ValueError(f"unknown permission risk tier: {self.risk_tier}")

@runtime_checkable
class Prompter(Protocol):
    async def ask(
        self,
        request: PermissionRequest,
        signal: Any = None,
    ) -> Decision:
        ...

class YoloPrompter:
    def __init__(
        self,
        inner: Prompter,
        initial: bool = False,
    ) -> None:
        self._inner = inner
        self._yolo = initial
        self._http_permissions: set[HTTPPermissions] = set()
        self.execution_policy: ExecutionPolicy | None = None

    def bind_execution_policy(self, policy: ExecutionPolicy) -> None:
        self.execution_policy = policy
        self.bind_http_permissions(policy.engagement.http_permissions)
        policy.set_yolo(self._yolo)

    def bind_http_permissions(self, permissions: HTTPPermissions) -> None:
        # Áp dụng chế độ do Runtime tin cậy chọn; không nhận từ gợi ý hay tham số LLM.
        self._http_permissions.add(permissions)
        permissions.set_yolo(self._yolo)

    def set_yolo(
        self,
        enabled: bool,
    ) -> None:
        self._yolo = enabled
        for permissions in self._http_permissions:
            permissions.set_yolo(enabled)
        if self.execution_policy is not None:
            self.execution_policy.set_yolo(enabled)

    def is_yolo(
        self,
    ) -> bool:
        return self._yolo

    def operator_review_prompter(self) -> Prompter:
        # Cấp bộ hỏi quyền gốc cho UI/CLI thực hiện thay đổi chính sách thủ công tường minh.
        return self._inner

    def clear_session_cache(self) -> None:
        clear = getattr(self._inner, "clear_session_cache", None)
        if callable(clear):
            clear()

    async def ask(
        self,
        request: PermissionRequest,
        signal: Any = None,
    ) -> Decision:
        if self._yolo and not request.force_operator:
            if self.execution_policy is not None:
                if self.execution_policy.nested_allowed():
                    return Decision.ALLOW_ONCE
                raise PermissionPolicyBlocked("blocked: permission-without-execution-receipt")
            if request.yolo_auto_approve:
                return Decision.ALLOW_ONCE

        return await self._inner.ask(
            request,
            signal,
        )

class AlwaysAllow:
    async def ask(
        self,
        request: PermissionRequest,
        signal: Any = None,
    ) -> Decision:
        return Decision.ALLOW_ONCE

class AlwaysDeny:
    async def ask(
        self,
        request: PermissionRequest,
        signal: Any = None,
    ) -> Decision:
        return Decision.DENY
