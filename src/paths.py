# Chính sách đường dẫn dùng chung của KAgent.
# Dữ liệu người dùng ở ~/.kagent; dữ liệu dự án theo dấu mốc dự án chứa thư mục hiện tại,
# không theo tùy ý thư mục con đang chạy lệnh.

from __future__ import annotations

import os
from pathlib import Path

APP_DIR_NAME = ".kagent"
ARTIFACT_DIR_NAME = "artifacts"
PROJECT_MARKERS = (".git", "pyproject.toml")


def user_data_root(home: str | Path | None = None) -> Path:
    # Lấy thư mục dữ liệu KAgent dùng chung của người dùng.
    base = Path(home).expanduser() if home is not None else Path.home()
    return base / APP_DIR_NAME


def project_root(start: str | Path | None = None) -> Path:
    # Tìm gốc dự án bao chứa, nếu không có thì dùng thư mục được cung cấp.
    # Biến môi trường hỗ trợ dự án thiếu dấu mốc; start tường minh vẫn ưu tiên.
    if start is None:
        override = os.getenv("KAGENT_PROJECT_ROOT")
        if override:
            return Path(override).expanduser().resolve()
        candidate = Path.cwd()
    else:
        # Đường dẫn tường minh vốn biểu diễn thư mục dự án; giữ hợp đồng này cho bên nhúng và kiểm thử.
        return Path(start).expanduser().resolve()

    candidate = candidate.resolve()
    if candidate.is_file():
        candidate = candidate.parent

    for directory in (candidate, *candidate.parents):
        if any((directory / marker).exists() for marker in PROJECT_MARKERS):
            return directory
    return candidate


def project_data_root(start: str | Path | None = None) -> Path:
    return project_root(start) / APP_DIR_NAME


def project_artifact_root(start: str | Path | None = None) -> Path:
    # Lấy gốc hiện vật dự án cho đầu ra để người dùng đọc.
    return project_root(start) / ARTIFACT_DIR_NAME


def project_coverage_path(
    session_id: str, start: str | Path | None = None,
) -> Path:
    # Lấy vị trí Coverage chuẩn của phiên trong dữ liệu dự án.
    return project_data_root(start) / "coverage" / f"{session_id}.json"


def legacy_coverage_path(
    session_id: str, start: str | Path | None = None,
) -> Path:
    # Lấy đường dẫn Coverage cũ cạnh findings để đọc tương thích.
    return project_root(start) / "findings" / f"coverage-{session_id}.json"


def legacy_project_data_root(start: str | Path | None = None) -> Path | None:
    # Tìm gốc dữ liệu cũ theo thư mục làm việc nếu khác gốc dự án.
    # Chỉ đọc tương thích ở đây; ghi mới phải dùng gốc dữ liệu dự án chuẩn.
    if start is not None:
        return None
    candidate = Path.cwd()
    candidate = candidate.resolve()
    if candidate.is_file():
        candidate = candidate.parent
    legacy = candidate / APP_DIR_NAME
    canonical = project_root() / APP_DIR_NAME
    return legacy if legacy != canonical else None
