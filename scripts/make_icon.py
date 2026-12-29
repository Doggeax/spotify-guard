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


def main() -> int:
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
