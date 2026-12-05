# Giải đường dẫn dùng chung cho công cụ đọc file được đóng gói trong thư mục Skill.

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path
import hashlib
import json
import uuid

from src.tools.common.outcome import ErrorKind, ToolOutput

from src.skills.registry import Registry as SkillRegistry

MAX_BYTES = 256 * 1024
MAX_PREVIEW_BYTES = 16 * 1024

DEFAULT_LINE_LIMIT = 200
MAX_LINE_LIMIT = 5000


def resolve_skill_dir(
    skills: SkillRegistry,
    skill_name: str,
) -> tuple[Path | None, str | None]:
    # Tìm thư mục Skill đã nạp hoặc trả thông báo lỗi cho LLM.
    if not skill_name:
        return None, "error: skill is required"

    skill = skills.get(skill_name)
    if not skill:
        return None, f'error: skill "{skill_name}" not loaded'

    return Path(skill.path).parent, None


def contained_in(base: Path, target: Path) -> bool:
    # Kiểm tra đường dẫn thực sau resolve có còn nằm trong thư mục gốc hay không.
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except (FileNotFoundError, ValueError):
        return False


def clamp_line_limit(limit: float | None) -> int:
    if limit is None:
        limit = DEFAULT_LINE_LIMIT
    return int(max(1, min(MAX_LINE_LIMIT, limit)))


def list_files(
    directory: Path,
    prefix: str = "",
    skip_root_names: Collection[str] = (),
) -> list[str]:
    # Liệt kê đường dẫn tương đối đọc được theo thứ tự, bỏ file quá lớn.
    # Các tên bỏ qua ở gốc chỉ áp dụng tầng đầu, không áp dụng mọi thư mục con.
    result: list[str] = []

    for entry in sorted(directory.iterdir()):
        # Không liệt kê nội dung ngoài gốc hoặc đi vào symlink thư mục, kể cả vòng lặp.
        # Bên đọc vẫn phải kiểm tra đường dẫn riêng.
        if not contained_in(directory, entry) or entry.is_symlink() and entry.is_dir():
            continue
        if not prefix and entry.name in skip_root_names:
            continue

        relative = f"{prefix}/{entry.name}" if prefix else entry.name

        if entry.is_dir():
            result.extend(list_files(entry, relative, skip_root_names))
            continue

        if not entry.is_file():
            continue

        if entry.stat().st_size > MAX_BYTES:
            continue

        result.append(relative)

    return sorted(result)


def render_file_preview(
    heading: str,
    raw: str,
    size: int,
    limit: int,
) -> str:
    # Dựng bản xem trước có tiêu đề, giới hạn cả dòng và byte.
    lines = raw.split("\n")
    total = len(lines)
    body = ''.join(raw.splitlines(keepends=True)[:limit])

    if len(body.encode("utf-8")) > MAX_PREVIEW_BYTES:
        body = body.encode('utf-8')[:MAX_PREVIEW_BYTES].decode('utf-8', errors='ignore') + f"\n...<truncated; {size} bytes on disk>"

    truncated = ""
    if total > limit:
        truncated = f"\n...<truncated at {limit} of {total} lines>"

    return f"# {heading} — {total} line(s), {size} bytes\n{body}{truncated}"


class SkillFilePages:
    # Quản lý phần đọc tiếp gắn đúng bộ tiếp nhận và nguồn bất biến.
    # Mã file phụ không phải mã kết quả lưu hay Evidence; đọc mới vẫn kiểm tra ranh giới Skill.
    def __init__(self):
        self.sources: dict[str, tuple[str, str, str]] = {}

    def preview(self, path: Path, heading: str, args: dict, limit: int, *,
                reader: str, source_args: dict[str, str]) -> ToolOutput:
        def paging_error(message: str, kind: ErrorKind) -> ToolOutput:
            recovery = {'tool': reader, 'arguments': {**source_args, 'limit': limit, 'start_char': 0}}
            return ToolOutput(message + '\nRecovery: ' + json.dumps(recovery)
                              + '\nRetry this fresh first-page call once, without source_ref. '
                                'Copy the published Next page arguments exactly; never guess a reference or offset. '
                                'If recovery still fails, report the limitation instead of repeating calls.',
                              status='error', error_kind=kind)

        start = args.get('start_char', 0)
        ref = args.get('source_ref')
        if type(start) is not int or start < 0:
            return ToolOutput('error: start_char must be a non-negative Unicode character offset',
                              status='error', error_kind='invalid_args')
        if (start and not ref) or (ref is not None and not isinstance(ref, str)):
            return paging_error('error: continuation requires the source_ref published by this reader',
                                'invalid_args')
        with path.open('rb') as source:
            data = source.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            return ToolOutput('error: auxiliary file exceeds the 256 KiB source limit',
                              status='error', error_kind='invalid_args')
        identity = (str(path.resolve()), heading, hashlib.sha256(data).hexdigest())
        if ref is not None and self.sources.get(ref) != identity:
            return paging_error('error: auxiliary source_ref unavailable or source changed; request a fresh first page',
                                'reference_unavailable')
        raw = data.decode('utf-8')
        if start > len(raw):
            return ToolOutput('error: start_char exceeds this source', status='error', error_kind='invalid_args')
        # Giữ đầy đủ dấu xuống dòng trong vùng ký tự để các trang nối lại đúng nguồn, cả dòng đơn rất dài.
        selected = ''.join(raw[start:].splitlines(keepends=True)[:limit])
        body = selected.encode('utf-8')[:MAX_PREVIEW_BYTES].decode('utf-8', errors='ignore')
        end = start + len(body)
        clipped = end < len(raw)
        result = render_file_preview(heading, raw[start:], len(data), limit)
        # Giữ cách hiển thị trang đầu cũ nhưng metadata tính đúng nội dung trước thông báo.
        # Trang đầu đầy đủ vẫn công bố mã nguồn và EOF để lần đọc nhỏ hơn không bị coi là nguồn khác.
        if ref is None:
            ref = next((key for key, value in self.sources.items() if value == identity), None)
            if ref is None:
                ref = 'sf_' + uuid.uuid4().hex
                if len(self.sources) >= 256:
                    del self.sources[next(iter(self.sources))]
                self.sources[ref] = identity
        if clipped:
            next_call = {'tool': reader, 'arguments': {
                **source_args, 'limit': limit, 'source_ref': ref, 'start_char': end,
            }}
            # Đặt lời gọi đọc tiếp trước phần thân và ở chân trang để dễ tiếp tục khi nội dung bị thu gọn.
            title, separator, content = result.partition('\n')
            result = title + ' | Next page: ' + json.dumps(next_call) + separator + content
        result += '\nContinuation: ' + json.dumps({
            'source_ref': ref, 'sha256': identity[2], 'offset_unit': 'unicode_characters',
            'start_char': start, 'end_char': end, 'next_start_char': end if clipped else None, 'source_chars': len(raw),
            'source_bytes': len(data), 'preview_bytes': len(body.encode('utf-8')),
            'instruction': 'Use this same reader, skill and file/path with source_ref and start_char. Do not pass sf_ references to read_tool_result.',
        })
        return ToolOutput(result, truncated=clipped)
