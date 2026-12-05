# Trợ giúp cấu trúc theo chiều rộng hội thoại hiện tại.
from __future__ import annotations

from dataclasses import dataclass
from io import StringIO

from rich.console import Console
from rich.table import Table
from rich.text import Text

from src.ui.render.sanitize import sanitize_text


@dataclass(frozen=True, slots=True)
class HelpSection:
    title: str
    rows: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class HelpDocument:
    summary: str
    sections: tuple[HelpSection, ...]
    footer: str

    def plain_text(self) -> str:
        # Giữ bản văn bản chưa xuống dòng cho bên dùng không phải widget.
        parts = [self.summary, ""]
        for section in self.sections:
            parts.append(section.title)
            parts.extend(f"  {label}  {description}" for label, description in section.rows)
            parts.append("")
        parts.append(self.footer)
        return "\n".join(parts)


def render_help(document: HelpDocument, width: int | None = None) -> str:
    # entry_view thêm hai ô tiền tố; RichLog không được xuống dòng lại làm lệch ranh giới ô.
    available = max(1, (width if width is not None else 80) - 2)
    output = StringIO()
    console = Console(file=output, width=available, color_system=None, highlight=False)
    console.print(Text(sanitize_text(document.summary), overflow="fold"))
    console.print()
    # Các phần dùng chung chiều rộng, không phụ thuộc lệnh dài nhất của từng phần.
    gap = 2
    command_width = min(42, max(1, (available - gap) * 2 // 5))
    for section in document.sections:
        console.print(Text(sanitize_text(section.title)))
        if available < 6:
            # Terminal quá hẹp cần giữ ô cho nội dung thay vì khung bảng.
            for label, description in section.rows:
                console.print(Text(sanitize_text(label), overflow="fold"))
                console.print(Text(sanitize_text(description), overflow="fold"))
        else:
            table = Table.grid(padding=(0, gap), expand=True)
            table.add_column(width=command_width, overflow="fold")
            table.add_column(ratio=1, overflow="fold")
            for label, description in section.rows:
                # Dùng ô Text để ngoặc và dấu gạch đứng của cú pháp không bị hiểu là markup.
                table.add_row(Text(sanitize_text(label)), Text(sanitize_text(description)))
            console.print(table)
        console.print()
    console.print(Text(sanitize_text(document.footer), overflow="fold"))
    return "\n".join(line.rstrip() for line in output.getvalue().splitlines())
