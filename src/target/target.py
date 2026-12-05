from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .origin import HTTPOrigin

# Bản chụp tên và địa chỉ đích để bàn giao trạng thái.
@dataclass(slots=True)
class TargetSnapshot:
    baseURL: str = ""
    name: str = ""

# Giữ Target đang hoạt động và phiên bản thay đổi địa chỉ; kiểm soát phạm vi nằm ở Engagement và Permission.
class Target:
    def __init__(
        self,
        base_url: str = "",
        name: str = "",
    ) -> None:
        self._base_url = base_url.strip()
        self._name = name.strip()
        self.revision = 0

    def base_url(self) -> str:
        return self._base_url

    def name(self) -> str:
        return self._name

    # Lấy origin chuẩn của địa chỉ hiện tại; địa chỉ thiếu hoặc lỗi chưa tạo được origin.
    def origin(self) -> HTTPOrigin | None:
        if not self._base_url:
            return None
        try:
            return HTTPOrigin.from_url(self._base_url)
        except ValueError:
            return None

    # Đổi địa chỉ và tăng phiên bản khi giá trị thực thay đổi để các bên phát hiện ngữ cảnh cũ.
    def set_base_url(
        self,
        url: str,
    ) -> None:
        if self._base_url != url.strip():
            self.revision += 1
        self._base_url = url.strip()

    def set_name(
        self,
        name: str,
    ) -> None:
        self._name = name.strip()

    # Xóa Target và làm cũ các ràng buộc đang dựa vào địa chỉ trước đó.
    def clear(self) -> None:
        if self._base_url:
            self.revision += 1
        self._base_url = ""
        self._name = ""

    def is_empty(self) -> bool:
        return not self._base_url and not self._name

    def empty(self) -> bool:
        return (
            self._base_url == ""
            and self._name == ""
        )

    def copy_from(
        self,
        other: Target | TargetSnapshot | None,
    ) -> None:
        if other is None:
            return

        if isinstance(other, Target):
            self.set_base_url(other._base_url)
            self.set_name(other._name)
            return

        self.set_base_url(other.baseURL)
        self.set_name(other.name)

    def to_dict(self) -> dict[str, str]:
        return {
            "baseURL": self._base_url,
            "name": self._name,
        }

    # Khôi phục Target từ dữ liệu phiên; thao tác này không khôi phục quyền HTTP tạm thời.
    @classmethod
    def from_dict(
        cls,
        raw: Any,
    ) -> Target:
        target = cls()

        if isinstance(raw, dict):
            base_url = raw.get("baseURL")
            name = raw.get("name")

            if isinstance(base_url, str):
                target.set_base_url(base_url)

            if isinstance(name, str):
                target.set_name(name)

        return target

def new_target() -> Target:
    return Target()
