# Tra phiên bản dự án dùng chung cho CLI và Runtime.
from __future__ import annotations

from importlib import metadata
from pathlib import Path
import tomllib


def get_version() -> str:
    # Ưu tiên phiên bản gói đã cài, nếu không có thì đọc phiên bản dự án nguồn.
    try:
        return metadata.version("kagent")
    except metadata.PackageNotFoundError:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        try:
            with pyproject.open("rb") as project_file:
                version = tomllib.load(project_file)["project"]["version"]
        except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
            return "unknown"
        return version if isinstance(version, str) and version else "unknown"


VERSION = get_version()


def describe() -> str:
    return f"kagent {VERSION}"
