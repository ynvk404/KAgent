from __future__ import annotations

import asyncio
import copy
import dataclasses
import json
import os
import random
import string
import uuid
import weakref
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, cast

from src.logger.hang_diagnostics import HangDiagnostics
from src.tools.common.runtime_metadata import load_runtime_limitations

from src.llm.core.types import (
    FunctionCall,
    GeminiProvider,
    Message,
    Role,
    ToolCall,
    ToolProvider,
)
from src.logger.logger import get_logger
from src.paths import user_data_root
from src.redaction.redact import redact_payload
from src.engagement.state import EngagementState
from src.target.target import Target
from src.workflow.state import WorkflowState

log = get_logger("session.store")


# Lưu thông tin tóm lược để tiếp tục công việc trong phiên
@dataclass
class SessionMemory:
    version: int = 1
    updated_at: str = ""
    compactions: int = 0
    last_compacted_at: str | None = None
    last_summary: str | None = None
    objectives: list[str] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    completed: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    tested: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    todos: list[str] = field(default_factory=list)
    # Cờ giới hạn lịch sử do bộ điều khiển quản lý, không lấy từ bản tóm tắt LLM.
    runtime_limitations: list[str] = field(default_factory=list)


# Cấu trúc dữ liệu lưu trạng thái phiên làm việc
@dataclass
class SessionFile:
    updated_at: str
    messages: list[Message]
    id: str | None = None
    target: Target | None = None
    memory: SessionMemory | None = None
    workflow: WorkflowState = field(default_factory=WorkflowState)
    engagement_state: EngagementState = field(default_factory=EngagementState)


@dataclass
class Summary:
    id: str
    path: str
    updated_at: datetime
    preview: str


def new_id() -> str:
    return str(uuid.uuid4())


def validate_id(session_id: str) -> None:
    if not session_id:
        raise ValueError("session id is required")

    if "/" in session_id or "\\" in session_id or ".." in session_id:
        raise ValueError(f"invalid session id: {session_id}")


def dir_from_path(path=None):
    if not path:
        return user_data_root() / "sessions"
    return Path(path).parent


FSYNC_EVERY = 5

# Các Store cùng vòng lặp dùng chung khóa cho lưu, xóa và ghi ngữ cảnh.
_SESSION_LOCKS: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()


def random_tmp_id():
    return "".join(random.choice(string.hexdigits.lower()) for _ in range(6))


def cleanup_stale_temps(directory: Path, max_age_seconds: int = 60):
    if not directory.exists():
        return

    now = datetime.now().timestamp()

    for file in directory.iterdir():
        if ".tmp." not in file.name and not file.name.endswith(".tmp"):
            continue

        try:
            age = now - file.stat().st_mtime
            if age > max_age_seconds:
                file.unlink(missing_ok=True)
        except OSError:
            log.warning("session: could not remove stale temp %s", file, exc_info=True)


def _tool_call_from_dict(d: Any) -> ToolCall | None:
    if not isinstance(d, dict):
        return None

    fn_data = d.get("function")
    if not isinstance(fn_data, dict):
        return None

    name = fn_data.get("name", "")
    arguments = fn_data.get("arguments", "")
    call_id = d.get("id", "")
    call_type = d.get("type", "function")
    if (
        not all(
            isinstance(value, str) for value in (name, arguments, call_id, call_type)
        )
        or call_type != "function"
    ):
        return None

    function = FunctionCall(
        name=name,
        arguments=arguments,
    )

    provider = None
    provider_data = d.get("provider")
    if isinstance(provider_data, dict):
        gemini_data = provider_data.get("gemini")
        gemini = None
        if isinstance(gemini_data, dict):
            thought_signature = gemini_data.get("thought_signature")
            if thought_signature is None or isinstance(thought_signature, str):
                gemini = GeminiProvider(thought_signature=thought_signature)
        provider = ToolProvider(gemini=gemini)

    return ToolCall(
        id=call_id,
        function=function,
        type=call_type,
        provider=provider,
    )


def _tool_calls_from_list(raw: Any) -> list[ToolCall] | None:
    if not isinstance(raw, list) or not raw:
        return None

    result = [
        tc for tc in (_tool_call_from_dict(item) for item in raw) if tc is not None
    ]
    return result or None


_MEMORY_KEY_ALIASES = {
    "updatedAt": "updated_at",
    "lastCompactedAt": "last_compacted_at",
    "lastSummary": "last_summary",
}

_MEMORY_FIELDS = {f.name for f in dataclasses.fields(SessionMemory)}


def _memory_from_dict(data: dict) -> SessionMemory | None:
    normalized: dict[str, Any] = {}
    for key, value in data.items():
        canonical = _MEMORY_KEY_ALIASES.get(key, key)
        if canonical in _MEMORY_FIELDS:
            normalized[canonical] = value

    list_fields = {
        "objectives",
        "plan",
        "completed",
        "findings",
        "tested",
        "files",
        "commands",
        "credentials",
        "todos",
    }
    optional_string_fields = {"last_compacted_at", "last_summary"}

    if (
        not isinstance(normalized.get("version", 1), int)
        or isinstance(normalized.get("version", 1), bool)
        or not isinstance(normalized.get("updated_at", ""), str)
        or not isinstance(normalized.get("compactions", 0), int)
        or isinstance(normalized.get("compactions", 0), bool)
        or any(
            value is not None and not isinstance(value, str)
            for key, value in normalized.items()
            if key in optional_string_fields
        )
        or any(
            not isinstance(value, list)
            or not all(isinstance(item, str) for item in value)
            for key, value in normalized.items()
            if key in list_fields
        )
    ):
        log.warning("session: dropping malformed session memory")
        return None

    normalized["runtime_limitations"] = load_runtime_limitations(normalized.get("runtime_limitations"))
    return SessionMemory(**normalized)


_MESSAGE_ROLES = {"system", "user", "assistant", "tool"}


def _message_from_dict(data: Any) -> Message | None:
    if not isinstance(data, dict):
        return None

    role = data.get("role", "user")
    content = data.get("content", "")
    if (
        not isinstance(role, str)
        or role not in _MESSAGE_ROLES
        or not isinstance(content, str)
    ):
        return None

    reasoning_content = data.get("reasoning_content")
    if reasoning_content is not None and not isinstance(reasoning_content, str):
        reasoning_content = None
    provider_state_provider = data.get("provider_state_provider")
    if not isinstance(provider_state_provider, str):
        provider_state_provider = None
    provider_state_model = data.get("provider_state_model")
    if not isinstance(provider_state_model, str):
        provider_state_model = None
    raw_parts = data.get("gemini_parts")
    gemini_parts = None
    if provider_state_provider == "gemini" and isinstance(raw_parts, list):
        from src.llm.providers.gemini import safe_replay_part
        gemini_parts = [part for raw in raw_parts if (part := safe_replay_part(raw))]

    tool_call_id = data.get("tool_call_id")
    if tool_call_id is not None and not isinstance(tool_call_id, str):
        tool_call_id = None

    name = data.get("name")
    if name is not None and not isinstance(name, str):
        name = None
    if role == "tool" and name == "workflow":
        from src.workflow.validation.context import without_transient_validation_context
        content = without_transient_validation_context(content, truncated=data.get("tool_truncated") is True)

    tool_status = data.get("tool_status")
    if tool_status not in ("success", "observation", "error", "cancelled", "pending"):
        tool_status = None
    tool_error_kind = data.get("tool_error_kind")
    if tool_error_kind not in (
        "permission_denied", "scope_denied", "timeout", "network", "tls",
        "invalid_args", "cancelled", "tool_exception",
        "permission_pending", "permission_timeout", "permission_stale", "policy_block",
        "workflow_state", "reference_unavailable",
    ):
        tool_error_kind = None
    tool_http_status = data.get("tool_http_status")
    if isinstance(tool_http_status, bool) or not isinstance(tool_http_status, int):
        tool_http_status = None
    tool_truncated = data.get("tool_truncated") is True
    http_sources = data.get("http_response_sources")
    if (role != "tool" or name not in {"http", "browser_capture_get", "read_http_observation"}
            or not isinstance(http_sources, list) or not 0 < len(http_sources) <= 6
            or any(not isinstance(ref, str) or len(ref) != 36 or not ref.startswith("obs_")
                   or any(c not in string.hexdigits.lower() for c in ref[4:]) for ref in http_sources)):
        http_sources = None
    from src.tools.common.runtime_metadata import RuntimeMetadata
    from src.session.tool_results import load_references
    references = [dataclasses.asdict(ref) for ref in load_references(data.get("tool_result_refs"))]
    scope = data.get("tool_result_scope")
    if not isinstance(scope, dict) or set(scope) != {"generation", "target", "project"} or not all(
        isinstance(value, str) and len(value) <= 64 for value in scope.values()
    ):
        scope = None

    activation = data.get("skill_activation")
    if (not isinstance(activation, dict) or set(activation) != {"id", "name", "fingerprint", "source"}
            or not all(isinstance(value, str) for value in activation.values())
            or len(activation["id"]) != 32 or len(activation["fingerprint"]) != 64
            or any(c not in "0123456789abcdef" for c in activation["id"] + activation["fingerprint"])
            or not 0 < len(activation["name"]) <= 128
            or activation["source"] not in {"manual", "model", "legacy"}
            or role not in {"system", "tool"}):
        activation = None

    return Message(
        role=cast(Role, role),
        content=content,
        reasoning_content=reasoning_content,
        provider_state_provider=provider_state_provider,
        provider_state_model=provider_state_model,
        gemini_parts=gemini_parts,
        tool_calls=_tool_calls_from_list(data.get("tool_calls")),
        tool_call_id=tool_call_id,
        name=name,
        tool_status=tool_status,
        tool_error_kind=tool_error_kind,
        tool_http_status=tool_http_status,
        tool_truncated=tool_truncated,
        tool_runtime=RuntimeMetadata.from_dict(data.get("tool_runtime")) if role == "tool" else None,
        tool_result_refs=references or None,
        tool_result_scope=scope,
        skill_activation=activation,
        skill_admission_required=role == "system" and data.get("skill_admission_required") is True,
        http_response_sources=http_sources,
    )


class SessionLoadError(RuntimeError):
    """A session file exists but could not be read back."""


def _restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        log.warning(
            "session: could not restrict permissions on %s; it may be "
            "readable by other users",
            path,
            exc_info=True,
        )


def _restrict_directory_permissions(path: Path) -> None:
    try:
        path.chmod(0o700)
    except (OSError, NotImplementedError):
        log.warning("session: could not restrict directory permissions on %s", path, exc_info=True)


# Đọc và ghi trạng thái phiên dưới dạng JSON
class Store:
    def __init__(
        self,
        path,
        session_id: str = "",
        diagnostics: HangDiagnostics | None = None,
    ):
        self.path = Path(path)
        self.id = session_id
        self.save_count = 0
        self.diagnostics = diagnostics
        key = os.path.abspath(self.path)
        self._write_lock = _SESSION_LOCKS.setdefault(key, asyncio.Lock())

    @staticmethod
    def new_with_id(directory, session_id):
        return Store(Path(directory) / f"{session_id}.json", session_id)

    def context_snapshot_path(self):
        session_id = self.id or self.path.stem or "session"
        return self.path.parent.parent / "context" / f"{session_id}.md"

    # ===== KHÔI PHỤC DỮ LIỆU PHIÊN =====
    # Đọc trạng thái phiên từ tệp JSON và trả về đối tượng SessionFile
    def load(self) -> SessionFile:
        # Phiên chưa có file trả trạng thái rỗng; lỗi đọc file hiện có phải báo rõ để tránh mất lịch sử.
        if not self.path.exists():
            return SessionFile(
                updated_at="",
                messages=[],
                id=self.id,
                target=None,
                memory=None,
                workflow=WorkflowState(),
                engagement_state=EngagementState(),
            )

        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            raise SessionLoadError(
                f"session: failed to read {self.path}: {err}"
            ) from err

        if not isinstance(raw, dict):
            raise SessionLoadError(f"session: {self.path}: not a JSON object")

        # Khôi phục thông điệp qua bộ đọc kiểm tra cấu trúc rồi nạp Session Memory và Target.
        raw_messages = raw.get("messages", [])
        messages: list[Message] = []
        for item in raw_messages if isinstance(raw_messages, list) else []:
            message = _message_from_dict(item)
            if message is not None:
                messages.append(message)

        memory = None
        memory_data = raw.get("memory")
        if isinstance(memory_data, dict):
            memory = _memory_from_dict(memory_data)

        target = None
        target_data = raw.get("target")
        if isinstance(target_data, dict):
            target = Target.from_dict(target_data)

        # Dựng Workflow theo hợp đồng phiên; lỗi mục tiêu được yêu cầu không bị bỏ qua âm thầm.
        workflow_data = raw.get("workflow")
        if workflow_data is not None and not isinstance(workflow_data, dict):
            log.warning("session: ignoring malformed workflow state")
        from src.workflow.planning.goals import RequestedGoalsLoadError
        try:
            workflow = WorkflowState.from_dict(workflow_data)
        except RequestedGoalsLoadError as err:
            raise SessionLoadError(f"session: {err}") from err

        # Khôi phục phạm vi tương tác; phiên cũ thiếu phạm vi có thể suy origin từ Target đã lưu.
        engagement_data = raw.get("engagement_state")
        if engagement_data is not None and not isinstance(engagement_data, dict):
            log.warning("session: ignoring malformed engagement state")
        engagement_state = EngagementState.from_dict(engagement_data)
        if not engagement_state.allowed_origins and target is not None:
            target_url = target.base_url()
            if target_url:
                try:
                    engagement_state.initialize_target(target_url)
                except ValueError:
                    log.warning("session: could not derive engagement scope from target")

        return SessionFile(
            updated_at=raw.get("updated_at", ""),
            id=raw.get("id", self.id),
            messages=messages,
            target=target,
            memory=memory,
            workflow=workflow,
            engagement_state=engagement_state,
        )

    # ===== CHỤP VÀ LƯU TRẠNG THÁI PHIÊN =====
    # Ghi trạng thái phiên hiện tại ra tệp JSON
    async def save(
        self,
        messages: list[Message],
        target: Target | None = None,
        memory: SessionMemory | None = None,
        workflow: WorkflowState | None = None,
        engagement_state: EngagementState | None = None,
    ) -> None:
        if not self.path or str(self.path) in ("", "."):
            return

        # Chụp dữ liệu trước điểm chờ đầu tiên để mỗi mốc lưu sở hữu đầu vào riêng.
        # Workflow và trạng thái tương tác được chiếu trên vòng lặp bộ điều khiển.
        # Worker chỉ ghi bản chụp cố định; kiểm tra chủ sở hữu riêng tại thời điểm thay file nguyên tử.
        snapshot = (
            copy.deepcopy(messages),
            copy.deepcopy(target.to_dict()) if target and not target.is_empty() else None,
            dataclasses.asdict(memory) if memory else None,
            copy.deepcopy(workflow.to_dict()) if workflow else None,
            copy.deepcopy(engagement_state.to_dict()) if engagement_state else None,
        )
        path, session_id = self.path, self.id
        loop = asyncio.get_running_loop()

        def stage(value: str) -> None:
            # Gửi chẩn đoán về vòng lặp bộ điều khiển, không xử lý trong worker ghi file.
            loop.call_soon_threadsafe(self._stage, value)

        # Giữ khóa suốt tuần tự hóa và ghi; worker phải kết thúc trước khi nhả khóa.
        async with self._write_lock:
            try:
                body = await _joined_thread(_serialize_session, session_id, snapshot, stage)
                self.save_count += 1
                need_fsync = self.save_count == 1 or self.save_count % FSYNC_EVERY == 0
                await _joined_thread(_write_session, path, body, need_fsync, stage)
            finally:
                self._clear_stage("session.save")

    def _stage(self, stage: str) -> None:
        if self.diagnostics is not None:
            self.diagnostics.set_stage(stage)

    def _clear_stage(self, operation: str) -> None:
        if self.diagnostics is not None and self.diagnostics.stage.startswith(operation):
            self.diagnostics.set_stage("idle")

    async def clear(self) -> None:
        if not self.path or str(self.path) in ("", "."):
            return
        async with self._write_lock:
            await _joined_thread(self.path.unlink, missing_ok=True)

    async def save_context_snapshot(self, markdown: str) -> str:
        if not self.path or str(self.path) in ("", "."):
            return ""
        out = self.context_snapshot_path()
        async with self._write_lock:
            return await _joined_thread(_write_context_snapshot, out, markdown)


async def _joined_thread(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    # Chờ công việc file kết thúc trong khi vẫn giữ quyền sở hữu, kể cả khi bị hủy nhiều lần.
    # Thu hồi lỗi của worker nhưng vẫn trả kết quả hủy cho bên gọi.
    # Không để thử lại, xóa hoặc khôi phục chạy đua với thao tác ghi nền còn hoạt động.
    pending = asyncio.create_task(asyncio.to_thread(fn, *args, **kwargs))
    cancelled = False
    while not pending.done():
        try:
            await asyncio.shield(pending)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        if not pending.cancelled():
            pending.exception()
        raise asyncio.CancelledError
    return pending.result()


# Chuyển bản chụp phiên thành JSON, tách ngữ cảnh tạm thời và giữ đúng trạng thái riêng của Provider.
def _serialize_session(session_id: str, snapshot: tuple, stage: Callable[[str], None]) -> str:
    messages, target, memory, workflow, engagement_state = snapshot
    stage("session.save.serialize_messages")
    serialized_messages = []
    http_content: dict[int, str] = {}
    from src.llm.providers.gemini import safe_replay_part
    from src.workflow.validation.context import without_transient_validation_context
    # Lưu hội thoại và liên kết công cụ, loại ngữ cảnh xác minh tạm thời khỏi phản hồi Workflow.
    for msg in messages:
        serialized: dict[str, Any] = {
            "role": msg.role,
            "content": (
                without_transient_validation_context(msg.content, truncated=msg.tool_truncated)
                if msg.role == "tool" and msg.name == "workflow" else msg.content
            ),
            "reasoning_content": msg.reasoning_content,
            "provider_state_provider": msg.provider_state_provider,
            "provider_state_model": msg.provider_state_model,
            "gemini_parts": (
                [
                    part
                    for raw in msg.gemini_parts
                    if (part := safe_replay_part(raw))
                ]
                if msg.provider_state_provider == "gemini" and msg.gemini_parts
                else None
            ),
            "tool_calls": (
                [dataclasses.asdict(tc) for tc in msg.tool_calls]
                if msg.tool_calls
                else None
            ),
            "tool_call_id": msg.tool_call_id,
            "name": msg.name,
        }
        if msg.role == "tool":
            if msg.tool_status is not None:
                serialized["tool_status"] = msg.tool_status
            if msg.tool_error_kind is not None:
                serialized["tool_error_kind"] = msg.tool_error_kind
            if msg.tool_http_status is not None:
                serialized["tool_http_status"] = msg.tool_http_status
            if msg.tool_truncated:
                serialized["tool_truncated"] = True
        if msg.role == "tool" and msg.tool_runtime is not None:
            serialized["tool_runtime"] = msg.tool_runtime.to_dict()
        if msg.skill_activation is not None:
            serialized["skill_activation"] = msg.skill_activation
        if msg.role == "system" and msg.skill_admission_required:
            serialized["skill_admission_required"] = True
        if msg.tool_result_refs:
            serialized["tool_result_refs"] = msg.tool_result_refs
        if msg.tool_result_scope:
            serialized["tool_result_scope"] = msg.tool_result_scope
        if msg.http_response_sources:
            serialized["http_response_sources"] = msg.http_response_sources
        # Tách nội dung HTTP đã được Agent tiếp nhận để giữ theo chính sách phiên lab riêng tư.
        if (msg.role == "tool" and msg.name in {"http", "browser_capture_get", "read_http_observation"}
                and msg.http_response_sources):
            http_content[len(serialized_messages)] = msg.content
            serialized["content"] = "[bounded HTTP content retained in private lab session]"
        serialized_messages.append(serialized)

    # Che dữ liệu phần còn lại của phiên trước khi lắp lại nội dung HTTP được phép giữ nguyên.
    data = redact_payload({
        "updated_at": datetime.now().isoformat(),
        "id": session_id if session_id else None,
        "target": target,
        "memory": memory,
        "workflow": workflow,
        "engagement_state": engagement_state,
        "messages": serialized_messages,
    })
    # Chính sách lab được người vận hành duyệt cho phép giữ phản hồi đích có giới hạn trong phiên riêng tư.
    # Nội dung khác vẫn qua bảo vệ hiện có; không quét lại phần HTTP đã được tiếp nhận.
    for index, content in http_content.items():
        data["messages"][index]["content"] = content

    stage("session.save.json_dumps")
    body = json.dumps(data, ensure_ascii=False) + "\n"
    return body


# Ghi phiên qua file tạm riêng tư rồi thay thế tại mốc kiểm tra chủ sở hữu.
def _write_session(path: Path, body: str, need_fsync: bool, stage: Callable[[str], None]) -> None:
    tmp = None
    created_tmp = False
    try:
        # Chuẩn bị thư mục riêng tư và tên file tạm không trùng.
        stage("session.save.mkdir")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _restrict_directory_permissions(path.parent)
        tmp = Path(str(path) + ".tmp." + random_tmp_id())

        stage("session.save.open_temp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created_tmp = True
        try:
            handle = os.fdopen(fd, "w", encoding="utf8")
        except BaseException:
            os.close(fd)
            raise
        # Ghi và xả file; đồng bộ xuống đĩa khi tới mốc fsync đã chọn.
        with handle as f:
            stage("session.save.write")
            f.write(body)
            stage("session.save.flush")
            f.flush()
            if need_fsync:
                stage("session.save.fsync")
                os.fsync(f.fileno())

        # Chỉ thay file phiên nếu mốc lưu vẫn thuộc chủ sở hữu hiện tại; lỗi trước đó dọn file tạm.
        stage("session.save.replace")
        from src.agent.ownership import checkpoint
        with checkpoint(path):
            os.replace(tmp, path)

        stage("session.save.chmod")
        _restrict_permissions(path)

    except Exception:
        if created_tmp and tmp is not None:
            tmp.unlink(missing_ok=True)
        raise


def _write_context_snapshot(out: Path, markdown: str) -> str:
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _restrict_directory_permissions(out.parent)

    if not markdown.endswith("\n"):
        markdown += "\n"

    tmp = Path(str(out) + ".tmp." + random_tmp_id())
    created_tmp = False

    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created_tmp = True
        try:
            handle = os.fdopen(fd, "w", encoding="utf8")
        except BaseException:
            os.close(fd)
            raise
        with handle as f:
            f.write(markdown)
            f.flush()
            os.fsync(f.fileno())

        from src.agent.ownership import checkpoint
        with checkpoint(out):
            os.replace(tmp, out)

        _restrict_permissions(out)

    except Exception:
        if created_tmp:
            tmp.unlink(missing_ok=True)
        raise

    return str(out)

_PREVIEW_MARKER = "\n\n# Referenced files\n\n"


def _first_user_preview(messages: list, max_len: int) -> str:
    for m in messages:
        role = m.get("role") if isinstance(m, dict) else getattr(m, "role", None)
        if role != "user":
            continue

        content = m.get("content") if isinstance(m, dict) else getattr(m, "content", "")
        content = content or ""

        idx = content.find(_PREVIEW_MARKER)
        if idx >= 0:
            content = content[:idx]

        first_line = content.split("\n", 1)[0].strip()

        chars = list(first_line)
        if len(chars) > max_len:
            return "".join(chars[: max_len - 1]) + "…"
        return first_line

    return "(no user messages)"


def list_dir(directory) -> list[Summary]:
    directory = Path(directory)
    if not directory.exists():
        return []

    try:
        entries = list(directory.iterdir())
    except OSError:
        log.warning("session: could not list %s", directory, exc_info=True)
        return []

    out: list[Summary] = []
    for entry in entries:
        if not entry.name.endswith(".json"):
            continue

        try:
            raw = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            log.warning("session: skipping unreadable session %s", entry, exc_info=True)
            continue

        if not isinstance(raw, dict):
            continue

        session_id = raw.get("id") or entry.stem

        updated_at_raw = raw.get("updated_at")
        try:
            updated_at = (
                datetime.fromisoformat(updated_at_raw)
                if updated_at_raw
                else datetime.fromtimestamp(0)
            )
        except (TypeError, ValueError):
            updated_at = datetime.fromtimestamp(0)

        out.append(
            Summary(
                id=session_id,
                path=str(entry),
                updated_at=updated_at,
                preview=_first_user_preview(raw.get("messages") or [], 80),
            )
        )

    out.sort(key=lambda s: s.updated_at, reverse=True)
    return out
