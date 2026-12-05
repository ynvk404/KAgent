# Neo con trỏ terminal cho trường nhập tự dựng trên Static.
from rich.style import Style
from textual.geometry import Offset, Region
from textual.strip import Strip
from textual.widgets import Static


# Metadata không hiển thị vẫn đi theo xuống dòng Rich/Textual và quy đổi chiều rộng ô.
CARET_STYLE = Style(meta={"kagent_caret": True})


class CursorStatic(Static):
    def render_lines(self, crop: Region) -> list[Strip]:
        strips = super().render_lines(crop)
        if self.screen is not self.app.screen:
            return strips
        for y, strip in enumerate(strips):
            x = 0
            for segment in strip:
                if segment.style is not None and segment.style.meta.get("kagent_caret"):
                    # Công bố vị trí con trỏ cuối qua Textual để hệ điều hành neo bộ gõ IME dù ẩn con trỏ phần cứng.
                    # Dùng kết quả đã áp CSS/cắt để khớp Unicode, đệm, cuộn và đổi kích thước.
                    self.app.cursor_position = self.region.offset + crop.offset + Offset(x, y)
                    return strips
                x += segment.cell_length
        return strips
