# Biến đổi dữ liệu phục vụ thu gọn lịch sử và giữ thông tin tiếp tục phiên.

import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional

from src.llm.core.types import Message
from src.tools.common.runtime_metadata import runtime_view
from src.session.store import SessionMemory
from src.workflow.state import WorkflowState
from src.workflow.validation.context import without_transient_validation_context
from .output_bounds import bound_distributed_content, _proportional_reductions


@dataclass
class SessionMemoryParsed:
    objectives: list[str] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    completed: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    tested: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    todos: list[str] = field(default_factory=list)


def recent_useful_turn(
    messages: list[Message],
    *,
    compact_message: Callable[[Message], Message],
    recent_message_char_limit: int,
) -> list[Message]:
    # Giữ yêu cầu gốc và câu trả lời cuối gần nhất, tránh mang lại kết quả công cụ quá lớn.
    user_index = next(
        (index for index in range(len(messages) - 1, -1, -1) if messages[index].role == "user"),
        None,
    )
    if user_index is None:
        return []

    recent = [compact_message(messages[user_index])]
    final_answer = next(
        (
            message
            for message in reversed(messages[user_index + 1 :])
            if message.role == "assistant" and message.content and not message.tool_calls
        ),
        None,
    )
    if final_answer is not None:
        # Khi câu trả lời bị cắt, metadata tiếp tục của provider không còn khớp an toàn.
        # Bỏ bước lịch sử này vì bản tóm lược đã giữ ý chính, tránh phát lại nội dung sai trạng thái.
        has_provider_state = (
            final_answer.reasoning_content is not None
            or final_answer.gemini_parts is not None
        )
        if not (has_provider_state and len(final_answer.content) > recent_message_char_limit):
            recent.append(compact_message(final_answer))
    return recent


def compact_recent_message(
    message: Message,
    recent_message_char_limit: int,
    *,
    replace_message: Callable[..., Any] = replace,
) -> Message:
    content = message.content or ""
    if len(content) <= recent_message_char_limit:
        return replace_message(message)
    marker_template = "\n[... {omitted} characters summarized during compaction ...]\n"
    retained = recent_message_char_limit
    for _ in range(10):
        marker = marker_template.format(omitted=len(content) - retained)
        next_retained = max(0, recent_message_char_limit - len(marker))
        if next_retained >= retained:
            break
        retained = next_retained
    marker = marker_template.format(omitted=len(content) - retained)
    head = retained // 2
    tail = retained - head
    bounded = (
        content[:head]
        + marker
        + content[-tail:]
    )
    return replace_message(
        message, content=bounded, reasoning_content=None, tool_calls=None,
        gemini_parts=None, provider_state_provider=None, provider_state_model=None,
    )


def remove_workflow_duplicates(
    memory: SessionMemory,
    workflow: WorkflowState,
    *,
    replace_memory: Callable[..., Any] = replace,
) -> SessionMemory:
    # Loại khỏi Session Memory các ghi chú đã có liên kết Candidate trong Workflow.
    candidate_ids = tuple(workflow.candidates)
    if not candidate_ids:
        return memory

    def keep(items: list[str]) -> list[str]:
        return [item for item in items if not any(value in item for value in candidate_ids)]

    return replace_memory(
        memory,
        objectives=keep(memory.objectives),
        plan=keep(memory.plan),
        completed=keep(memory.completed),
        findings=keep(memory.findings),
        tested=keep(memory.tested),
        files=keep(memory.files),
        commands=keep(memory.commands),
        credentials=keep(memory.credentials),
        todos=keep(memory.todos),
    )


def format_history_for_compaction(
    messages: list[Message],
    *,
    redact_payload: Callable[[str], str],
) -> str:
    lines: list[str] = []

    for message in messages:
        if not message.content and (not message.tool_calls or len(message.tool_calls) == 0):
            continue

        if message.name:
            lines.append(f"\n[{message.role}:{message.name}]")
        else:
            lines.append(f"\n[{message.role}]")

        if message.content:
            content = (without_transient_validation_context(message.content, truncated=message.tool_truncated)
                       if message.role == "tool" and message.name == "workflow" else message.content)
            admitted_http = (message.role == "tool" and message.name in {"http", "browser_capture_get"}
                             and bool(message.http_response_sources))
            lines.append(content if admitted_http else redact_payload(content))

        if message.tool_calls:
            for tool_call in message.tool_calls:
                lines.append(
                    f"tool_call {tool_call.id} "
                    f"{tool_call.function.name} "
                    f"{redact_payload(tool_call.function.arguments)}"
                )

    return "\n".join(lines)


def bounded_history_for_compaction(
    messages: list[Message],
    *,
    input_char_limit: int,
    format_history: Callable[[list[Message]], str],
    sanitize_content: Callable[[str], str],
) -> str:
    # Làm sạch trước khi lấy các vùng đại diện để không tách bí mật khỏi tên trường nhận diện.
    # Dữ liệu riêng của provider giữ nguyên dạng đóng gói.
    safe_messages = [replace(message, content=(message.content if (
                         message.role == "tool" and message.name in {"http", "browser_capture_get"}
                         and message.http_response_sources) else sanitize_content(
                         without_transient_validation_context(message.content, truncated=message.tool_truncated)
                         if message.role == "tool" and message.name == "workflow" else message.content)))
                     for message in messages]
    blocks = [format_history([message]) for message in safe_messages]
    full = "\n".join(block for block in blocks if block)
    if len(full) <= input_char_limit:
        return full

    notice = (
        "[system]\nOlder conversation text was omitted because "
        f"the compaction input exceeded {input_char_limit} characters. "
        "Preserve continuity from persistent memory "
        "and the newest visible context below."
    )
    remaining = input_char_limit - len(notice)
    # Chọn phần lịch sử mới nhất theo dung lượng tối thiểu hữu ích của từng message,
    # để câu trả lời dài không chiếm hết chỗ của kết quả công cụ cần giữ.
    selected: list[tuple[Message, int]] = []
    for message, block in reversed(list(zip(safe_messages, blocks))):
        if not block:
            continue
        # Đo phần bao thông điệp bằng nội dung tối thiểu, tính cả Tool Calls mà bộ định dạng sẽ giữ.
        envelope_cost = len(format_history([replace(message, content="x")])) - 1
        minimum = min(len(message.content), 1024)
        cost = envelope_cost + minimum + 1  # Tính cả dấu xuống dòng nối với thông báo bỏ nội dung.
        if cost > remaining:
            break
        selected.append((message, minimum))
        remaining -= cost
    selected.reverse()
    capacities = [len(message.content) - minimum for message, minimum in selected]
    allocations = _proportional_reductions(capacities, remaining)
    bounded_blocks: list[str] = []
    for (message, minimum), allocation in zip(selected, allocations):
        content = bound_distributed_content(
            message.content, minimum + allocation, minimum_retained_length=minimum,
            elision_prefix="[conversation content elided for compaction",
        )
        if message.tool_runtime is not None:
            content, _ = runtime_view(content, message.tool_runtime,
                delivery="unavailable" if message.tool_runtime.delivery == "unavailable" else "elided",
                budget=minimum + allocation,
                render=lambda size: bound_distributed_content(message.content, size,
                    minimum_retained_length=min(minimum, size),
                    elision_prefix="[conversation content elided for compaction"))
        bounded_blocks.append(format_history([replace(message, content=content)]))
    return "\n".join([notice, *bounded_blocks])


def merge_list(
    prev: Optional[list[str]],
    next_items: list[str],
    cap: int = 24,
) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []

    for item in (prev or []) + next_items:

        clean = " ".join(item.split()).strip()

        if not clean:
            continue

        key = clean.lower()

        if key in seen:
            continue

        seen.add(key)

        if len(clean) > 240:
            clean = clean[:239] + "…"

        out.append(clean)

    if cap is not None:
        return out[-cap:]

    return out


def parse_compaction_summary(
    summary: str,
    *,
    split_sections: Callable[[str], dict[str, list[str]]],
    get_section_items: Callable[[dict[str, list[str]], list[str]], list[str]],
    parsed_memory_type: Callable[..., SessionMemoryParsed] = SessionMemoryParsed,
) -> SessionMemoryParsed:
    sections = split_sections(summary)

    files_and_commands = get_section_items(
        sections,
        [
            "files and commands",
        ],
    )

    return parsed_memory_type(
        objectives=get_section_items(
            sections,
            [
                "current objective",
                "target and scope",
            ],
        ),

        plan=get_section_items(
            sections,
            [
                "plan",
            ],
        ),

        completed=get_section_items(
            sections,
            [
                "completed tasks",
            ],
        ),

        findings=get_section_items(
            sections,
            [
                "findings and evidence",
            ],
        ),

        tested=get_section_items(
            sections,
            [
                "tested surface",
                "decisions and assumptions",
            ],
        ),

        files=[
            item
            for item in files_and_commands
            if re.search(
                r"(?:^|[\s/])[\w.-]+\.\w+|/|\\",
                item,
            )
        ],

        commands=[
            item
            for item in files_and_commands
            if re.search(
                r"`[^`]+`|\b(?:curl|npm|git|rg|python|node|ffuf|nuclei|sqlmap|httpx)\b",
                item,
            )
        ],

        credentials=get_section_items(
            sections,
            [
                "credentials and placeholders",
            ],
        ),

        todos=get_section_items(
            sections,
            [
                "open todos",
                "next best actions",
            ],
        ),
    )


def section_items(
    sections: dict[str, list[str]],
    names: list[str],
    *,
    heading_normalizer: Callable[[str], str],
) -> list[str]:
    out: list[str] = []

    for name in map(heading_normalizer, names):

        for line in sections.get(name, []):

            item = re.sub(
                r"^\s*(?:[-*]|\d+[.)])\s+",
                "",
                line,
            ).strip()

            if not item:
                continue

            if re.match(
                r"^none\b|^n/a$",
                item,
                re.IGNORECASE,
            ):
                continue

            out.append(item)

    return out


def normalize_heading(s: str) -> str:
    return re.sub(
        r"[:#]",
        "",
        s.lower(),
    ).strip()


def split_markdown_sections(
    text: str,
    *,
    heading_normalizer: Callable[[str], str],
) -> dict[str, list[str]]:
    sections = {}
    current = "summary"

    for raw in text.replace("\r\n", "\n").split("\n"):

        heading = re.match(
            r"^#{1,3}\s+(.+?)\s*$",
            raw
        )

        if heading and heading.group(1):
            current = heading_normalizer(
                heading.group(1)
            )

            if current not in sections:
                sections[current] = []

            continue

        if current not in sections:
            sections[current] = []

        sections[current].append(raw)

    return sections
