"""Иконки приложения и статусов, нарисованные кодом через Pillow.

Никаких внешних графических файлов — иконка полностью воспроизводима и не имеет
проблем с авторскими правами при публикации на GitHub.
"""

from __future__ import annotations

from PIL import Image, ImageDraw

SPOTIFY_GREEN = "#1DB954"
DARK_BG = "#121212"


def draw_app_icon(size: int = 128) -> Image.Image:
    """Зелёный круг с тремя дугами звука на тёмном скруглённом фоне."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(2, int(size * 0.04))
    draw.rounded_rectangle(
        (pad, pad, size - pad, size - pad),
        radius=int(size * 0.24),
        fill=DARK_BG,
    )

    m = int(size * 0.14)
    draw.ellipse((m, m, size - m, size - m), fill=SPOTIFY_GREEN)

    # Три звуковые дуги (отрисованы дугами окружностей).
    cx = size * 0.5
    cy = size * 0.5
    line_w = max(2, int(size * 0.065))
    for i, scale in enumerate((0.50, 0.34, 0.19)):
        r = size * scale
        # Центрируем дуги с небольшим наклоном слева направо, как волна.
        offset_y = int(size * 0.03 * (2 - i))
        bbox = (cx - r, cy - r + offset_y, cx + r, cy + r + offset_y)
        draw.arc(bbox, start=200, end=340, fill=DARK_BG, width=line_w)
    return img


def draw_status_icon(state: str) -> Image.Image:
    """Цветной кружок со значком состояния для трея."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    palette = {
        "ok": ("#1DB954", "check"),
        "starting": ("#3B82F6", "dots"),
        "scanning": ("#3B82F6", "dots"),
        "suspect": ("#F59E0B", "bang"),
        "cooldown": ("#F59E0B", "clock"),
        "offline": ("#FB923C", "bang"),
        "error": ("#EF4444", "cross"),
        "needs_admin": ("#EF4444", "bang"),
        "paused": ("#6B7280", "pause"),
    }
    color, glyph = palette.get(state, ("#1DB954", "check"))

    draw.ellipse((3, 3, size - 3, size - 3), fill=color, outline="#111111", width=2)
    white = "#FFFFFF"

    if glyph == "check":
        draw.line([(18, 33), (28, 43), (47, 22)], fill=white, width=7, joint="curve")
    elif glyph == "cross":
        draw.line([(21, 21), (43, 43)], fill=white, width=7)
        draw.line([(43, 21), (21, 43)], fill=white, width=7)
    elif glyph == "bang":
        draw.rounded_rectangle((28, 15, 36, 39), radius=3, fill=white)
        draw.ellipse((28, 45, 36, 53), fill=white)
    elif glyph == "pause":
        draw.rectangle((21, 19, 28, 45), fill=white)
        draw.rectangle((36, 19, 43, 45), fill=white)
    elif glyph == "dots":
        for x in (19, 30, 41):
            draw.ellipse((x - 4, 28, x + 4, 36), fill=white)
    elif glyph == "clock":
        draw.ellipse((16, 16, 48, 48), outline=white, width=5)
        draw.line([(32, 23), (32, 32), (40, 36)], fill=white, width=4)

    return img


def icon_cache_key(state: str) -> str:
    return state if state in {"ok", "starting", "scanning", "suspect", "cooldown", "offline", "error", "needs_admin", "paused"} else "ok"
