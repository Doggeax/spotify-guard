"""Генерация assets/icon.ico для exe и ярлыков (рисуется кодом, без внешних файлов).

Запуск из корня репозитория:
    python scripts/make_icon.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spotify_guard.icons import draw_app_icon  # noqa: E402


def _ensure_utf8_stdio() -> None:
    """Чтобы русские сообщения не падали с UnicodeEncodeError на системах с локалью cp1252/cp1251."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main() -> int:
    _ensure_utf8_stdio()
    out_dir = ROOT / "assets"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "icon.ico"

    base = draw_app_icon(256)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base.save(out_path, format="ICO", sizes=sizes)
    print(f"Иконка сохранена: {out_path} ({out_path.stat().st_size} байт)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
