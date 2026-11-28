"""Іконка програми (щит із галочкою, як `ui/static/favicon.svg`) — малюється кодом через Pillow.

Так у репозиторії немає двійкових файлів іконок: іконку для треї малюємо під час запуску, а
`.ico`/`.png` для збірки .exe створює `packaging/sec-auditor.spec` через `save_icons()`.
Pillow — необов'язкова залежність (`pip install "sec-auditor[desktop]"`).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PIL.Image import Image

BLUE = (37, 99, 235, 255)  # #2563eb — колір бренду в інтерфейсі
WHITE = (255, 255, 255, 255)
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def _bezier(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 24,
) -> list[tuple[float, float]]:
    """Точки кубічної кривої Безьє (Pillow не вміє криві, лише багатокутники)."""
    points = []
    for i in range(1, steps + 1):
        t = i / steps
        u = 1 - t
        x = u**3 * p0[0] + 3 * u**2 * t * p1[0] + 3 * u * t**2 * p2[0] + t**3 * p3[0]
        y = u**3 * p0[1] + 3 * u**2 * t * p1[1] + 3 * u * t**2 * p2[1] + t**3 * p3[1]
        points.append((x, y))
    return points


def shield_outline() -> list[tuple[float, float]]:
    """Контур щита в координатах 32×32 — ті самі точки, що в шляху favicon.svg."""
    return [
        (16, 2.5),
        (5, 6.8),
        (5, 14.8),
        *_bezier((5, 14.8), (5, 21.7), (9.6, 27.3), (16, 29)),
        *_bezier((16, 29), (22.4, 27.3), (27, 21.7), (27, 14.8)),
        (27, 6.8),
    ]


def draw_icon(size: int = 64) -> Image:
    """Квадратна RGBA-картинка заданого розміру. Малюємо вчетверо більшою й зменшуємо —
    так краї згладжені навіть на 16×16."""
    from PIL import Image, ImageDraw

    big = size * 4
    scale = big / 32
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.polygon([(x * scale, y * scale) for x, y in shield_outline()], fill=BLUE)
    check = [(11 * scale, 16.3 * scale), (14.4 * scale, 19.7 * scale), (21.2 * scale, 12.7 * scale)]
    width = round(2.6 * scale)
    draw.line(check, fill=WHITE, width=width, joint="curve")
    radius = width / 2
    for x, y in (check[0], check[-1]):  # круглі кінці лінії, як stroke-linecap="round"
        draw.ellipse((x - radius, y - radius, x + radius, y + radius), fill=WHITE)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def save_icons(folder: Path) -> dict[str, Path]:
    """`.ico` (Windows, кілька розмірів в одному файлі) і `.png` 512×512 (macOS, Linux)."""
    folder.mkdir(parents=True, exist_ok=True)
    ico, png = folder / "sec-auditor.ico", folder / "sec-auditor.png"
    draw_icon(256).save(ico, sizes=ICO_SIZES)
    draw_icon(512).save(png)
    return {"ico": ico, "png": png}
