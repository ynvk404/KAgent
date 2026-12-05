# Làm sạch bản sao trước khi xem trước, hiển thị hoặc sao chép.
from __future__ import annotations

import re

from src.redaction.redact import redact_payload
from src.tools.common.approval_display import redact_approval


def sanitize_text(text: str) -> str:
    # Escape ký tự điều khiển C0/C1 và mảnh ESC/CSI/OSC trước định dạng tin cậy.
    # Hiển thị dạng ký tự thay vì thực thi lệnh terminal; giữ xuống dòng, tab và Unicode thường.
    text = text.replace("\r\n", "\n")
    text = re.sub(
        r"[\x00-\x08\x0b-\x1f\x7f-\x9f]",
        lambda match: f"\\x{ord(match.group()):02x}",
        text,
    )
    # Luồng ngắt có thể chỉ chứa nửa đầu khối khóa riêng tư.
    text = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
        "[REDACTED PRIVATE KEY]", text,
    )
    return redact_approval(str(redact_payload(text)))
