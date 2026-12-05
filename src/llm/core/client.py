
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import TypeGuard

from src.llm.core.types import ChatRequest, ChatResponse
from src.llm.core.reasoning import ReasoningCapabilities

class Client(ABC):

    def reasoning_capabilities(
        self, *, has_tools: bool = False
    ) -> ReasoningCapabilities | None:
        # Client chưa khai báo khả năng suy luận vẫn giữ cách tạo yêu cầu Provider hiện có.
        return None

    @abstractmethod
    def name(self) -> str:
        ...

    @abstractmethod
    def model(self) -> str:
        ...

    @abstractmethod
    async def chat(
        self,
        request: ChatRequest,
        signal: object | None = None,
    ) -> ChatResponse:
        ...


class StreamingClient(Client, ABC):

    @abstractmethod
    async def chat_stream(
        self,
        request: ChatRequest,
        on_delta: Callable[[str], None],
        signal: object | None = None,
    ) -> ChatResponse:
        ...


# ===== KIỂM TRA KẾT NỐI PROVIDER =====


class Pinger(ABC):

    @abstractmethod
    async def ping(
        self,
        signal: object | None = None,
    ) -> None:
        ...


def is_streaming(client: Client) -> TypeGuard[StreamingClient]:
    return isinstance(client, StreamingClient)


def is_pinger(client: Client) -> TypeGuard[Pinger]:
    return isinstance(client, Pinger)
